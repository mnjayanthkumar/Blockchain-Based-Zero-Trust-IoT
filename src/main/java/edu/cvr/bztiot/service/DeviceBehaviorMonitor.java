
package edu.cvr.bztiot.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Deque;
import java.util.LinkedList;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class DeviceBehaviorMonitor {

    @Value("${trust.behavior.max-messages-per-minute:20}")
    private int maxMessagesPerMinute;

    // Sensor anomaly thresholds
    @Value("${trust.sensor.temperature.min:0}")
    private double minTemperature;

    @Value("${trust.sensor.temperature.max:50}")
    private double maxTemperature;

    @Value("${trust.sensor.humidity.min:0}")
    private double minHumidity;

    @Value("${trust.sensor.humidity.max:100}")
    private double maxHumidity;

    @Value("${trust.sensor.light.min:0}")
    private double minLight;

    @Value("${trust.sensor.light.max:4095}")
    private double maxLight;

    // Sliding window of received message timestamps.
    private final Map<String, Deque<Instant>> messageTimestamps =
            new ConcurrentHashMap<>();

    // Last accepted message timestamp for each device.
    private final Map<String, Long> lastSequenceNumbers =
            new ConcurrentHashMap<>();

    // Per-device locks for thread-safe replay detection.
    private final Map<String, Object> replayLocks =
            new ConcurrentHashMap<>();

    // Unauthorized topic attempts.
    private final Map<String, Boolean> unauthorizedTopicFlags =
            new ConcurrentHashMap<>();

    // ---------------------------------------------------------
    // RATE LIMITING
    // ---------------------------------------------------------

    public boolean recordMessageAndCheckRate(String deviceCode) {

        Instant now = Instant.now();
        Instant oneMinuteAgo = now.minusSeconds(60);

        Deque<Instant> timestamps =
                messageTimestamps.computeIfAbsent(
                        deviceCode,
                        k -> new LinkedList<>()
                );

        synchronized (timestamps) {

            // Remove messages older than 60 seconds.
            while (!timestamps.isEmpty()
                    && timestamps.peekFirst().isBefore(oneMinuteAgo)) {

                timestamps.pollFirst();
            }

            // Record the current message.
            timestamps.addLast(now);

            return timestamps.size() > maxMessagesPerMinute;
        }
    }

    public long getMessageCountInLastMinute(String deviceCode) {

        Deque<Instant> timestamps =
                messageTimestamps.get(deviceCode);

        if (timestamps == null) {
            return 0;
        }

        Instant oneMinuteAgo = Instant.now().minusSeconds(60);

        synchronized (timestamps) {

            return timestamps.stream()
                    .filter(t -> t.isAfter(oneMinuteAgo))
                    .count();
        }
    }

    // ---------------------------------------------------------
    // REPLAY DETECTION
    // ---------------------------------------------------------

    /**
     * Uses the device timestamp as a temporary replay-detection
     * mechanism until explicit sequence numbers are implemented.
     *
     * Equal or older timestamps are rejected as potential replays.
     */
    public boolean checkAndRecordTimestamp(
            String deviceCode,
            long messageTimestampMs) {

        Object lock = replayLocks.computeIfAbsent(
                deviceCode,
                k -> new Object()
        );

        synchronized (lock) {

            Long lastSeen = lastSequenceNumbers.get(deviceCode);

            if (lastSeen != null && messageTimestampMs <= lastSeen) {
                return true;
            }

            lastSequenceNumbers.put(
                    deviceCode,
                    messageTimestampMs
            );

            return false;
        }
    }

    // ---------------------------------------------------------
    // UNAUTHORIZED TOPIC TRACKING
    // ---------------------------------------------------------

    public void recordUnauthorizedTopicAttempt(String deviceCode) {

        unauthorizedTopicFlags.put(
                deviceCode,
                Boolean.TRUE
        );
    }

    public boolean hasUnauthorizedTopicAttempt(String deviceCode) {

        return Boolean.TRUE.equals(
                unauthorizedTopicFlags.get(deviceCode)
        );
    }

    // ---------------------------------------------------------
    // SENSOR ANOMALY DETECTION
    // ---------------------------------------------------------

    /**
     * Checks the three sensor readings against configured ranges.
     *
     * Returns the number of anomalous sensor readings.
     */
    public int countSensorAnomalies(
            double temperature,
            double humidity,
            double lightIntensity) {

        int anomalyCount = 0;

        // Temperature validation
        if (!Double.isFinite(temperature)
                || temperature < minTemperature
                || temperature > maxTemperature) {

            anomalyCount++;
        }

        // Humidity validation
        if (!Double.isFinite(humidity)
                || humidity < minHumidity
                || humidity > maxHumidity) {

            anomalyCount++;
        }

        // Light intensity validation
        if (!Double.isFinite(lightIntensity)
                || lightIntensity < minLight
                || lightIntensity > maxLight) {

            anomalyCount++;
        }

        return anomalyCount;
    }

    // ---------------------------------------------------------
    // BEHAVIOUR FLAG CLEANUP
    // ---------------------------------------------------------

    public void clearFlags(String deviceCode) {

        unauthorizedTopicFlags.remove(deviceCode);
    }

    // ---------------------------------------------------------
    // DEVICE RESET
    // ---------------------------------------------------------

    public void resetDevice(String deviceCode) {

        messageTimestamps.remove(deviceCode);
        lastSequenceNumbers.remove(deviceCode);
        replayLocks.remove(deviceCode);
        unauthorizedTopicFlags.remove(deviceCode);
    }
}
