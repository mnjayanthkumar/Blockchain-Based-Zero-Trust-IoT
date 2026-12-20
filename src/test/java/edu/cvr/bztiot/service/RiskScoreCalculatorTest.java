
package edu.cvr.bztiot.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.*;

class RiskScoreCalculatorTest {

    private RiskScoreCalculator calculator;

    @BeforeEach
    void setUp() {
        calculator = new RiskScoreCalculator();

        ReflectionTestUtils.setField(calculator, "w1", 0.35);
        ReflectionTestUtils.setField(calculator, "w2", 0.30);
        ReflectionTestUtils.setField(calculator, "w3", 0.15);
        ReflectionTestUtils.setField(calculator, "w4", 0.20);

        ReflectionTestUtils.setField(
                calculator, "sensorAnomalyPenalty", 20);
    }

    private TrustInputs normalInputs() {
        return TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 10)
                .deviceStatus(false, false)
                .build();
    }

    @Test
    void shouldCalculateTrustScoreForNormalDevice() {
        var result = calculator.calculate(normalInputs());

        assertEquals(100, result.trustScore());
        assertEquals(100, result.behavioralScore());
    }

    @Test
    void shouldReduceBehavioralScoreForRateLimitViolation() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 10)
                .rateLimitExceeded(true)
                .deviceStatus(false, false)
                .build();

        var result = calculator.calculate(inputs);

        assertEquals(60, result.behavioralScore());
        assertEquals(88, result.trustScore());
    }

    @Test
    void shouldReduceBehavioralScoreForReplayAttack() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 10)
                .replayDetected(true)
                .deviceStatus(false, false)
                .build();

        var result = calculator.calculate(inputs);

        assertEquals(50, result.behavioralScore());
        assertEquals(85, result.trustScore());
    }

    @Test
    void shouldReduceBehavioralScoreForUnauthorizedTopic() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 10)
                .unauthorizedTopicAttempted(true)
                .deviceStatus(false, false)
                .build();

        var result = calculator.calculate(inputs);

        assertEquals(70, result.behavioralScore());
        assertEquals(91, result.trustScore());
    }

    @Test
    void shouldReduceScoreForThreeSensorAnomalies() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 10)
                .sensorAnomalies(3)
                .deviceStatus(false, false)
                .build();

        var result = calculator.calculate(inputs);

        assertEquals(40, result.behavioralScore());
        assertEquals(82, result.trustScore());
    }

    @Test
    void shouldReturnZeroForRevokedDevice() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 10)
                .deviceStatus(true, false)
                .build();

        var result = calculator.calculate(inputs);

        assertEquals(0, result.trustScore());
        assertEquals(0, result.securityStateScore());
    }

    @Test
    void shouldReduceHistoricalScoreForViolations() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 10)
                .recentViolations(2)
                .deviceStatus(false, false)
                .build();

        var result = calculator.calculate(inputs);

        assertEquals(50, result.historicalScore());
        assertEquals(93, result.trustScore());
    }

    @Test
    void shouldLimitSensorAnomaliesToThree() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 10)
                .sensorAnomalies(5)
                .deviceStatus(false, false)
                .build();

        var result = calculator.calculate(inputs);

        assertEquals(40, result.behavioralScore());
        assertEquals(82, result.trustScore());
    }
}
