
package edu.cvr.bztiot.service;

import edu.cvr.bztiot.model.*;
import edu.cvr.bztiot.repository.AccessDecisionLogRepository;
import edu.cvr.bztiot.repository.DeviceRepository;
import edu.cvr.bztiot.repository.SecurityEventRepository;
import edu.cvr.bztiot.repository.TrustScoreHistoryRepository;
import edu.cvr.bztiot.service.AccessPolicyService.DecisionResult;
import edu.cvr.bztiot.service.RiskScoreCalculator.TrustComponents;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

@Service
public class TrustEvaluationService {

    private final RiskScoreCalculator calculator;
    private final AccessPolicyService policyService;
    private final DeviceBehaviorMonitor behaviorMonitor;
    private final SecurityEventService eventService;

    private final DeviceRepository deviceRepository;
    private final TrustScoreHistoryRepository historyRepository;
    private final AccessDecisionLogRepository decisionRepository;
    private final SecurityEventRepository securityEventRepository;

    @Value("${trust.behavior.violation-window-minutes:60}")
    private int violationWindowMinutes;

    @Value("${trust.behavior.max-messages-per-minute:20}")
    private int maxMessagesPerMinute;

    public TrustEvaluationService(
            RiskScoreCalculator calculator,
            AccessPolicyService policyService,
            DeviceBehaviorMonitor behaviorMonitor,
            SecurityEventService eventService,
            DeviceRepository deviceRepository,
            TrustScoreHistoryRepository historyRepository,
            AccessDecisionLogRepository decisionRepository,
            SecurityEventRepository securityEventRepository) {

        this.calculator = calculator;
        this.policyService = policyService;
        this.behaviorMonitor = behaviorMonitor;
        this.eventService = eventService;
        this.deviceRepository = deviceRepository;
        this.historyRepository = historyRepository;
        this.decisionRepository = decisionRepository;
        this.securityEventRepository = securityEventRepository;
    }

    @Transactional
    public EvaluationResult evaluate(
            String deviceCode,
            String reportedFirmwareHash,
            long messageTimestampMs,
            String triggerEvent,
            int sensorAnomalyCount) {

        Instant now = Instant.now();

        // STEP 1: Identify the device.
        Optional<Device> deviceOptional =
                deviceRepository.findByDeviceCode(deviceCode);

        if (deviceOptional.isEmpty()) {
            return EvaluationResult.denied(
                    "Unknown device. Device is not registered.",
                    0
            );
        }

        Device device = deviceOptional.get();

        int scoreBefore = device.getTrustScore() != null
                ? device.getTrustScore()
                : 50;

        // STEP 2: Monitor device behaviour.
        boolean rateLimitExceeded =
                behaviorMonitor.recordMessageAndCheckRate(deviceCode);

        boolean replayDetected =
                messageTimestampMs > 0
                && behaviorMonitor.checkAndRecordTimestamp(
                        deviceCode, messageTimestampMs
                );

        boolean unauthorizedTopic =
                behaviorMonitor.hasUnauthorizedTopicAttempt(deviceCode);

        // STEP 3: Verify firmware hash.
        String expectedHash = device.getExpectedFirmwareHash();

        boolean firmwareMismatch =
                reportedFirmwareHash != null
                && !reportedFirmwareHash.isBlank()
                && expectedHash != null
                && !expectedHash.isBlank()
                && !reportedFirmwareHash.equals(expectedHash);

        // STEP 4: Collect recent security violations.
        Instant windowStart = now.minus(
                Duration.ofMinutes(Math.max(0, violationWindowMinutes))
        );

        List<String> violationTypes = List.of(
                "AUTH_FAILED",
                "RATE_LIMIT_EXCEEDED",
                "FIRMWARE_MISMATCH",
                "REPLAY_DETECTED"
        );

        long recentSecurityEvents =
                securityEventRepository
                        .countByDeviceCodeAndEventTypeInAndCreatedAtAfter(
                                deviceCode,
                                violationTypes,
                                windowStart
                        );

        // STEP 5: Collect authentication information.
        Instant lastAuthAt = device.getLastAuthAt();

        boolean everAuthenticated = lastAuthAt != null;

        long minutesSinceAuth = Long.MAX_VALUE;

        if (everAuthenticated) {
            minutesSinceAuth = Math.max(
                    0,
                    Duration.between(lastAuthAt, now).toMinutes()
            );
        }

        int authenticationFailures = device.getAuthFailureCount();

        // STEP 6: Build trust inputs.
        TrustInputs inputs = TrustInputs.forDevice(deviceCode)
                .authenticated(
                        everAuthenticated,
                        authenticationFailures,
                        minutesSinceAuth
                )
                .rateLimitExceeded(rateLimitExceeded)
                .replayDetected(replayDetected)
                .unauthorizedTopicAttempted(unauthorizedTopic)
                .sensorAnomalies(
                        Math.max(0, Math.min(sensorAnomalyCount, 3))
                )
                .recentViolations(
                        (int) Math.min(
                                recentSecurityEvents,
                                Integer.MAX_VALUE
                        )
                )
                .deviceStatus(
                        device.getStatus() == DeviceStatus.REVOKED,
                        device.getStatus() == DeviceStatus.QUARANTINED
                )
                .firmwareHashMismatch(firmwareMismatch)
                .build();

        // STEP 7: Calculate dynamic trust score.
        TrustComponents components = calculator.calculate(inputs);

        int newScore = components.trustScore();

        // STEP 8: Obtain the policy decision.
        DecisionResult decision =
                policyService.decide(inputs, newScore);

        String actualDecision = decision.decision().name();

        // STEP 9: Record detected security events.
        if (rateLimitExceeded) {

            long messageCount =
                    behaviorMonitor.getMessageCountInLastMinute(
                            deviceCode
                    );

            eventService.recordRateLimitExceeded(
                    deviceCode,
                    messageCount,
                    maxMessagesPerMinute,
                    scoreBefore,
                    newScore,
                    actualDecision
            );
        }

        if (replayDetected) {
            eventService.recordReplayDetected(
                    deviceCode,
                    scoreBefore,
                    newScore
            );
        }

        if (firmwareMismatch) {
            eventService.recordFirmwareMismatch(
                    deviceCode,
                    reportedFirmwareHash,
                    scoreBefore,
                    newScore,
                    actualDecision
            );
        }

        // Record sensor anomalies.
        if (sensorAnomalyCount > 0) {

            eventService.record(
                    deviceCode,
                    "SENSOR_ANOMALY",
                    "HIGH",
                    sensorAnomalyCount
                            + " sensor reading(s) outside configured ranges. "
                            + "Behavioral trust evaluation applied."
            );
        }

        // STEP 10: Enforce quarantine.
        boolean statusChanged = false;

        if (decision.decision() == AccessDecision.QUARANTINE
                && device.getStatus() == DeviceStatus.ACTIVE) {

            device.setStatus(DeviceStatus.QUARANTINED);

            eventService.recordQuarantineEnforced(
                    deviceCode,
                    newScore,
                    decision.reason()
            );

            statusChanged = true;
        }

        // STEP 11: Update device information.
        device.setTrustScore(newScore);
        device.setLastSeenAt(now);

        deviceRepository.save(device);

        // STEP 12: Save trust-score history.
        TrustScoreHistory snapshot = new TrustScoreHistory();

        snapshot.setDeviceCode(deviceCode);
        snapshot.setIdentityScore(components.identityScore());
        snapshot.setBehavioralScore(components.behavioralScore());
        snapshot.setHistoricalScore(components.historicalScore());
        snapshot.setSecurityStateScore(
                components.securityStateScore()
        );
        snapshot.setTrustScore(newScore);
        snapshot.setAccessDecision(actualDecision);

        snapshot.setTriggerEvent(
                triggerEvent != null && !triggerEvent.isBlank()
                        ? triggerEvent
                        : "MQTT_MESSAGE"
        );

        snapshot.setRecordedAt(now);

        historyRepository.save(snapshot);

        // STEP 13: Save access decision log.
        AccessDecisionLog log = new AccessDecisionLog();

        log.setDeviceCode(deviceCode);
        log.setOperation(
                "PUBLISH:iot/" + deviceCode + "/temperature"
        );
        log.setTrustScore(newScore);
        log.setDecision(actualDecision);
        log.setReason(decision.reason());
        log.setEnforced(decision.enforced());
        log.setDecidedAt(now);

        decisionRepository.save(log);

        // STEP 14: Clear processed temporary behaviour flags.
        behaviorMonitor.clearFlags(deviceCode);

        // STEP 15: Return evaluation result.
        return new EvaluationResult(
                decision.decision(),
                decision.blocks(),
                newScore,
                decision.reason(),
                components,
                statusChanged
        );
    }

    public record EvaluationResult(
            AccessDecision decision,
            boolean blocked,
            int trustScore,
            String reason,
            TrustComponents components,
            boolean deviceStatusChanged
    ) {

        static EvaluationResult denied(String reason, int score) {
            return new EvaluationResult(
                    AccessDecision.DENY,
                    true,
                    score,
                    reason,
                    null,
                    false
            );
        }
    }
}
