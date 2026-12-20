
package edu.cvr.bztiot.service;

import edu.cvr.bztiot.model.*;
import edu.cvr.bztiot.repository.*;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class TrustEvaluationServiceTest {

    @Mock
    private RiskScoreCalculator calculator;

    @Mock
    private AccessPolicyService policyService;

    @Mock
    private DeviceBehaviorMonitor behaviorMonitor;

    @Mock
    private SecurityEventService eventService;

    @Mock
    private DeviceRepository deviceRepository;

    @Mock
    private TrustScoreHistoryRepository historyRepository;

    @Mock
    private AccessDecisionLogRepository decisionRepository;

    @Mock
    private SecurityEventRepository securityEventRepository;

    private TrustEvaluationService service;

    private Device device;

    private final String deviceCode = "TEST_DEVICE";
    private final String firmwareHash = "valid-firmware-hash";

    @BeforeEach
    void setUp() {

        service = new TrustEvaluationService(
                calculator,
                policyService,
                behaviorMonitor,
                eventService,
                deviceRepository,
                historyRepository,
                decisionRepository,
                securityEventRepository
        );

        device = new Device();
        device.setDeviceCode(deviceCode);
        device.setExpectedFirmwareHash(firmwareHash);
        device.setStatus(DeviceStatus.ACTIVE);
        device.setTrustScore(100);
        device.setLastAuthAt(Instant.now());
        device.setAuthFailureCount(0);
    }

    private void prepareNormalEvaluation() {

        when(behaviorMonitor.recordMessageAndCheckRate(deviceCode))
                .thenReturn(false);


        when(behaviorMonitor.hasUnauthorizedTopicAttempt(deviceCode))
                .thenReturn(false);

        when(securityEventRepository
                .countByDeviceCodeAndEventTypeInAndCreatedAtAfter(
                        eq(deviceCode), anyList(), any(Instant.class)))
                .thenReturn(0L);
    }

    @Test
    void shouldDenyUnknownDevice() {

        when(deviceRepository.findByDeviceCode(deviceCode))
                .thenReturn(Optional.empty());

        var result = service.evaluate(
                deviceCode, firmwareHash, 0,
                "TEST", 0
        );

        assertEquals(AccessDecision.DENY, result.decision());
        assertTrue(result.blocked());
        assertEquals(0, result.trustScore());

        verify(deviceRepository, never()).save(any());
    }

    @Test
    void shouldAllowTrustedDevice() {

        prepareNormalEvaluation();

        when(deviceRepository.findByDeviceCode(deviceCode))
                .thenReturn(Optional.of(device));

        var components = new RiskScoreCalculator.TrustComponents(
                100, 100, 100, 100, 100, "Normal device"
        );

        when(calculator.calculate(any(TrustInputs.class)))
                .thenReturn(components);

        when(policyService.decide(any(TrustInputs.class), eq(100)))
                .thenReturn(new AccessPolicyService.DecisionResult(
                        AccessDecision.ALLOW,
                        "Trusted device",
                        false
                ));

        var result = service.evaluate(
                deviceCode, firmwareHash, 0,
                "TEST", 0
        );

        assertEquals(AccessDecision.ALLOW, result.decision());
        assertFalse(result.blocked());
        assertEquals(100, result.trustScore());
        assertFalse(result.deviceStatusChanged());

        verify(deviceRepository).save(device);
        verify(historyRepository).save(any(TrustScoreHistory.class));
        verify(decisionRepository).save(any(AccessDecisionLog.class));
        verify(behaviorMonitor).clearFlags(deviceCode);
    }

    @Test
    void shouldDetectFirmwareMismatch() {

        prepareNormalEvaluation();

        when(deviceRepository.findByDeviceCode(deviceCode))
                .thenReturn(Optional.of(device));

        var components = new RiskScoreCalculator.TrustComponents(
                100, 100, 100, 30, 86, "Firmware mismatch"
        );

        when(calculator.calculate(any(TrustInputs.class)))
                .thenReturn(components);

        when(policyService.decide(any(TrustInputs.class), eq(86)))
                .thenReturn(new AccessPolicyService.DecisionResult(
                        AccessDecision.QUARANTINE,
                        "Firmware mismatch",
                        true
                ));

        var result = service.evaluate(
                deviceCode, "incorrect-firmware-hash",
                0, "TEST", 0
        );

        assertEquals(AccessDecision.QUARANTINE, result.decision());
        assertTrue(result.blocked());
        assertEquals(DeviceStatus.QUARANTINED, device.getStatus());
        assertTrue(result.deviceStatusChanged());

        ArgumentCaptor<TrustInputs> captor =
                ArgumentCaptor.forClass(TrustInputs.class);

        verify(calculator).calculate(captor.capture());

        assertTrue(captor.getValue().isFirmwareHashMismatch());
    }

    @Test
    void shouldApplySensorAnomalyPenaltyInput() {

        prepareNormalEvaluation();

        when(deviceRepository.findByDeviceCode(deviceCode))
                .thenReturn(Optional.of(device));

        var components = new RiskScoreCalculator.TrustComponents(
                100, 40, 100, 100, 82, "Sensor anomalies"
        );

        when(calculator.calculate(any(TrustInputs.class)))
                .thenReturn(components);

        when(policyService.decide(any(TrustInputs.class), eq(82)))
                .thenReturn(new AccessPolicyService.DecisionResult(
                        AccessDecision.ALLOW,
                        "Allowed with reduced trust",
                        false
                ));

        var result = service.evaluate(
                deviceCode, firmwareHash, 0,
                "SENSOR_UPDATE", 3
        );

        assertEquals(82, result.trustScore());

        ArgumentCaptor<TrustInputs> captor =
                ArgumentCaptor.forClass(TrustInputs.class);

        verify(calculator).calculate(captor.capture());

        assertEquals(3, captor.getValue().getSensorAnomalyCount());

        verify(eventService).record(
                eq(deviceCode),
                eq("SENSOR_ANOMALY"),
                eq("HIGH"),
                anyString()
        );
    }

    @Test
    void shouldUseDefaultTriggerEventWhenMissing() {

        prepareNormalEvaluation();

        when(deviceRepository.findByDeviceCode(deviceCode))
                .thenReturn(Optional.of(device));

        var components = new RiskScoreCalculator.TrustComponents(
                100, 100, 100, 100, 100, "Normal device"
        );

        when(calculator.calculate(any(TrustInputs.class)))
                .thenReturn(components);

        when(policyService.decide(any(TrustInputs.class), eq(100)))
                .thenReturn(new AccessPolicyService.DecisionResult(
                        AccessDecision.ALLOW,
                        "Trusted device",
                        false
                ));

        service.evaluate(
                deviceCode, firmwareHash, 0, null, 0
        );

        ArgumentCaptor<TrustScoreHistory> captor =
                ArgumentCaptor.forClass(TrustScoreHistory.class);

        verify(historyRepository).save(captor.capture());

        assertEquals(
                "MQTT_MESSAGE",
                captor.getValue().getTriggerEvent()
        );
    }
}
