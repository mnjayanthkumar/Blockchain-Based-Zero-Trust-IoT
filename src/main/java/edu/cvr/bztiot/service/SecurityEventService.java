
package edu.cvr.bztiot.service;

import edu.cvr.bztiot.model.SecurityEvent;
import edu.cvr.bztiot.repository.SecurityEventRepository;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
public class SecurityEventService {

    private final SecurityEventRepository repository;

    public SecurityEventService(SecurityEventRepository repository) {
        this.repository = repository;
    }

    // Record a simple event without trust-score information.
    @Transactional
    public SecurityEvent record(
            String deviceCode,
            String eventType,
            String severity,
            String detail) {

        return record(
                deviceCode,
                eventType,
                severity,
                detail,
                null,
                null,
                null
        );
    }

    // Record a complete security event.
    @Transactional
    public SecurityEvent record(
            String deviceCode,
            String eventType,
            String severity,
            String detail,
            Integer scoreBefore,
            Integer scoreAfter,
            String accessDecision) {

        SecurityEvent event = new SecurityEvent();

        event.setDeviceCode(deviceCode);
        event.setEventType(eventType);
        event.setSeverity(severity);
        event.setDetail(detail);
        event.setTrustScoreBefore(scoreBefore);
        event.setTrustScoreAfter(scoreAfter);
        event.setAccessDecision(accessDecision);
        event.setCreatedAt(Instant.now());

        return repository.save(event);
    }

    // Authentication success event.
    public SecurityEvent recordAuthSuccess(
            String deviceCode,
            int scoreBefore,
            int scoreAfter) {

        return record(
                deviceCode,
                "AUTH_SUCCESS",
                "INFO",
                "Challenge-response authentication succeeded. Trust score: "
                        + scoreBefore + " -> " + scoreAfter + ".",
                scoreBefore,
                scoreAfter,
                "ALLOW"
        );
    }

    // Authentication failure event.
    public SecurityEvent recordAuthFailed(
            String deviceCode,
            int failures,
            int scoreBefore,
            int scoreAfter,
            String decision) {

        String severity = failures >= 3 ? "HIGH" : "MEDIUM";

        return record(
                deviceCode,
                "AUTH_FAILED",
                severity,
                "Authentication failed. Consecutive failure #"
                        + failures + ". Trust score: "
                        + scoreBefore + " -> " + scoreAfter + ".",
                scoreBefore,
                scoreAfter,
                decision
        );
    }

    // Rate-limit event with the actual policy decision.
    public SecurityEvent recordRateLimitExceeded(
            String deviceCode,
            long messagesInWindow,
            long limit,
            int scoreBefore,
            int scoreAfter,
            String actualDecision) {

        return record(
                deviceCode,
                "RATE_LIMIT_EXCEEDED",
                "HIGH",
                "Device sent " + messagesInWindow
                        + " messages in the last minute (limit: "
                        + limit + "). Trust score: "
                        + scoreBefore + " -> " + scoreAfter + ".",
                scoreBefore,
                scoreAfter,
                actualDecision
        );
    }

    // Backward-compatible method for existing callers.
    @Deprecated
    public SecurityEvent recordRateLimitExceeded(
            String deviceCode,
            long messagesInWindow,
            long limit,
            int scoreBefore,
            int scoreAfter) {

        return recordRateLimitExceeded(
                deviceCode,
                messagesInWindow,
                limit,
                scoreBefore,
                scoreAfter,
                null
        );
    }

    // Firmware mismatch event with the actual policy decision.
    public SecurityEvent recordFirmwareMismatch(
            String deviceCode,
            String reported,
            int scoreBefore,
            int scoreAfter,
            String actualDecision) {

        return record(
                deviceCode,
                "FIRMWARE_MISMATCH",
                "HIGH",
                "Reported firmware hash '" + reported
                        + "' does not match registered expected hash. "
                        + "Possible tampering or unauthorized firmware update. "
                        + "Trust score: " + scoreBefore
                        + " -> " + scoreAfter + ".",
                scoreBefore,
                scoreAfter,
                actualDecision
        );
    }

    // Backward-compatible method for existing callers.
    @Deprecated
    public SecurityEvent recordFirmwareMismatch(
            String deviceCode,
            String reported,
            int scoreBefore,
            int scoreAfter) {

        return recordFirmwareMismatch(
                deviceCode,
                reported,
                scoreBefore,
                scoreAfter,
                null
        );
    }

    // Replay detection event.
    public SecurityEvent recordReplayDetected(
            String deviceCode,
            int scoreBefore,
            int scoreAfter) {

        return record(
                deviceCode,
                "REPLAY_DETECTED",
                "CRITICAL",
                "Message with a previously-seen sequence number was received. "
                        + "Possible replay attack. Message rejected. "
                        + "Trust score: " + scoreBefore
                        + " -> " + scoreAfter + ".",
                scoreBefore,
                scoreAfter,
                "DENY"
        );
    }

    // Quarantine enforcement event.
    public SecurityEvent recordQuarantineEnforced(
            String deviceCode,
            int trustScore,
            String reason) {

        return record(
                deviceCode,
                "QUARANTINE_ENFORCED",
                "HIGH",
                "Device moved to QUARANTINE status. Trust score: "
                        + trustScore + ". Reason: " + reason,
                trustScore,
                trustScore,
                "QUARANTINE"
        );
    }
}
