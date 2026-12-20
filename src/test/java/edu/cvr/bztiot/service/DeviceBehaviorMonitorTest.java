
package edu.cvr.bztiot.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.*;

class DeviceBehaviorMonitorTest {

    private DeviceBehaviorMonitor monitor;

    @BeforeEach
    void setUp() {
        monitor = new DeviceBehaviorMonitor();

        ReflectionTestUtils.setField(
                monitor, "maxMessagesPerMinute", 20);

        ReflectionTestUtils.setField(
                monitor, "minTemperature", 0.0);

        ReflectionTestUtils.setField(
                monitor, "maxTemperature", 50.0);

        ReflectionTestUtils.setField(
                monitor, "minHumidity", 0.0);

        ReflectionTestUtils.setField(
                monitor, "maxHumidity", 100.0);

        ReflectionTestUtils.setField(
                monitor, "minLight", 0.0);

        ReflectionTestUtils.setField(
                monitor, "maxLight", 4095.0);
    }

    @Test
    void shouldAllowMessagesWithinRateLimit() {

        boolean exceeded = false;

        for (int i = 0; i < 20; i++) {
            exceeded = monitor.recordMessageAndCheckRate("TEST_DEVICE");
        }

        assertFalse(exceeded);
    }

    @Test
    void shouldDetectRateLimitExceeded() {

        for (int i = 0; i < 20; i++) {
            monitor.recordMessageAndCheckRate("TEST_DEVICE");
        }

        boolean exceeded =
                monitor.recordMessageAndCheckRate("TEST_DEVICE");

        assertTrue(exceeded);
    }

    @Test
    void shouldDetectReplayTimestamp() {

        monitor.checkAndRecordTimestamp("TEST_DEVICE", 1000);

        boolean replayDetected =
                monitor.checkAndRecordTimestamp("TEST_DEVICE", 1000);

        assertTrue(replayDetected);
    }

    @Test
    void shouldAcceptNewerTimestamp() {

        monitor.checkAndRecordTimestamp("TEST_DEVICE", 1000);

        boolean replayDetected =
                monitor.checkAndRecordTimestamp("TEST_DEVICE", 2000);

        assertFalse(replayDetected);
    }

    @Test
    void shouldRecordUnauthorizedTopicAttempt() {

        monitor.recordUnauthorizedTopicAttempt("TEST_DEVICE");

        assertTrue(
                monitor.hasUnauthorizedTopicAttempt("TEST_DEVICE"));
    }

    @Test
    void shouldDetectSensorAnomalies() {

        int anomalies =
                monitor.countSensorAnomalies(55, 110, 5000);

        assertEquals(3, anomalies);
    }

    @Test
    void shouldAcceptNormalSensorReadings() {

        int anomalies =
                monitor.countSensorAnomalies(25, 45, 1000);

        assertEquals(0, anomalies);
    }

    @Test
    void shouldAcceptSensorValuesAtBoundaries() {

        int anomalies =
                monitor.countSensorAnomalies(0, 100, 4095);

        assertEquals(0, anomalies);
    }
}
