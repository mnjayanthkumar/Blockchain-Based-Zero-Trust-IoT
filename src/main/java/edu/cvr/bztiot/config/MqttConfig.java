
package edu.cvr.bztiot.config;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import edu.cvr.bztiot.model.SensorReading;
import edu.cvr.bztiot.repository.DeviceRepository;
import edu.cvr.bztiot.repository.SensorReadingRepository;
import edu.cvr.bztiot.repository.SecurityEventRepository;
import edu.cvr.bztiot.service.DeviceBehaviorMonitor;
import edu.cvr.bztiot.service.SecurityEventService;
import edu.cvr.bztiot.service.TrustEvaluationService;

import org.eclipse.paho.client.mqttv3.MqttConnectOptions;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import org.springframework.integration.annotation.ServiceActivator;
import org.springframework.integration.channel.DirectChannel;
import org.springframework.integration.config.EnableIntegration;
import org.springframework.integration.core.MessageProducer;

import org.springframework.integration.mqtt.core.DefaultMqttPahoClientFactory;
import org.springframework.integration.mqtt.core.MqttPahoClientFactory;
import org.springframework.integration.mqtt.inbound.MqttPahoMessageDrivenChannelAdapter;
import org.springframework.integration.mqtt.support.MqttHeaders;

import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.MessageHandler;

import java.time.Instant;
import java.util.Iterator;
import java.util.Set;

@Configuration
@EnableIntegration
public class MqttConfig {

    @Value("${mqtt.broker.url}")
    private String brokerUrl;

    @Value("${mqtt.client.id}")
    private String clientId;

    @Value("${mqtt.topic}")
    private String topic;

    private final ObjectMapper objectMapper = new ObjectMapper();

    // Handles per-device message throttling
    private final DeviceMessageThrottle messageThrottle =
            new DeviceMessageThrottle();

    // RESTRICT devices can send one accepted message every 10 seconds
    private static final long RESTRICTED_INTERVAL_MS = 10000;

    // MQTT Client Factory
    @Bean
    public MqttPahoClientFactory mqttClientFactory() {

        DefaultMqttPahoClientFactory factory =
                new DefaultMqttPahoClientFactory();

        MqttConnectOptions options = new MqttConnectOptions();

        options.setServerURIs(new String[]{brokerUrl});
        options.setCleanSession(true);
        options.setAutomaticReconnect(true);

        factory.setConnectionOptions(options);

        return factory;
    }

    // MQTT Input Channel
    @Bean
    public MessageChannel mqttInputChannel() {
        return new DirectChannel();
    }

    // MQTT Subscriber
    @Bean
    public MessageProducer inbound() {

        MqttPahoMessageDrivenChannelAdapter adapter =
                new MqttPahoMessageDrivenChannelAdapter(
                        clientId,
                        mqttClientFactory(),
                        topic
                );

        adapter.setCompletionTimeout(5000);
        adapter.setQos(1);
        adapter.setOutputChannel(mqttInputChannel());

        return adapter;
    }

    // MQTT Message Handler
    @Bean
    @ServiceActivator(inputChannel = "mqttInputChannel")
    public MessageHandler handler(
            SensorReadingRepository sensorRepo,
            DeviceRepository deviceRepo,
            SecurityEventRepository eventRepo,
            TrustEvaluationService trustEngine,
            SecurityEventService eventService,
            DeviceBehaviorMonitor behaviorMonitor) {

        return message -> {

            String payload = null;

            try {

                // Get incoming payload
                payload = message.getPayload().toString();

                // Get actual MQTT topic
                String receivedTopic = message.getHeaders()
                        .get(MqttHeaders.RECEIVED_TOPIC, String.class);

                System.out.println("--------------------------------");
                System.out.println("[MQTT] Topic: " + receivedTopic);
                System.out.println("[MQTT] Raw: " + payload);
                System.out.println("--------------------------------");

                // Parse JSON
                JsonNode json = objectMapper.readTree(payload);

                if (json == null || !json.isObject()) {
                    System.err.println("[MQTT] REJECTED: Invalid JSON payload.");
                    return;
                }

                // Extract device information
                String deviceCode = json.has("deviceCode")
                        ? json.get("deviceCode").asText()
                        : "UNKNOWN";

                String reportedHash = json.has("firmwareHash")
                        ? json.get("firmwareHash").asText()
                        : null;

                long timestampMs = json.has("timestamp")
                        ? json.get("timestamp").asLong()
                        : 0L;

                // --------------------------------------------
                // EXTRACT SENSOR VALUES
                // --------------------------------------------

                double temperature = getSensorValue(json, "temperature");
                double humidity = getSensorValue(json, "humidity");
                double lightIntensity = getSensorValue(json, "lightIntensity");

                // --------------------------------------------
                // ZERO TRUST: MQTT TOPIC IDENTITY VALIDATION
                // --------------------------------------------

                if (receivedTopic == null) {
                    System.err.println(
                            "[MQTT] REJECTED: Missing MQTT topic."
                    );
                    return;
                }

                String[] topicParts = receivedTopic.split("/");

                if (topicParts.length != 3
                        || !topicParts[0].equals("bztiot")
                        || !topicParts[2].equals("temperature")) {

                    System.err.println(
                            "[MQTT] REJECTED: Invalid MQTT topic: "
                                    + receivedTopic
                    );
                    return;
                }

                String topicDeviceCode = topicParts[1];

                if (!topicDeviceCode.equals(deviceCode)) {

                    System.err.println(
                            "[SECURITY] MQTT identity mismatch! Topic device: "
                                    + topicDeviceCode
                                    + ", Payload device: "
                                    + deviceCode
                    );

                    // Record the event against the registered payload device.
                    // This also handles unregistered topic device IDs.
                    if (deviceRepo.findByDeviceCode(deviceCode).isPresent()) {

                        eventService.record(
                                deviceCode,
                                "UNAUTHORIZED_TOPIC",
                                "HIGH",
                                "MQTT topic device ID (" + topicDeviceCode
                                        + ") does not match payload deviceCode ("
                                        + deviceCode + ")."
                        );

                        System.out.println(
                                "[SECURITY] Unauthorized MQTT topic event "
                                        + "recorded for: " + deviceCode
                        );
                    }

                    return;
                }

                // --------------------------------------------
                // SENSOR ANOMALY DETECTION
                // --------------------------------------------

                int sensorAnomalyCount =
                        behaviorMonitor.countSensorAnomalies(
                                temperature,
                                humidity,
                                lightIntensity
                        );

                System.out.println(
                        "[SENSOR] Temperature: " + temperature
                                + ", Humidity: " + humidity
                                + ", Light: " + lightIntensity
                );

                System.out.println(
                        "[SENSOR] Anomaly count: " + sensorAnomalyCount
                );

                // --------------------------------------------
                // ZERO TRUST EVALUATION
                // --------------------------------------------

                TrustEvaluationService.EvaluationResult result =
                        trustEngine.evaluate(
                                deviceCode,
                                reportedHash,
                                timestampMs,
                                "MQTT_MESSAGE",
                                sensorAnomalyCount
                        );

                System.out.printf(
                        "[MQTT] %s -> trust=%d decision=%s%n",
                        deviceCode,
                        result.trustScore(),
                        result.decision()
                );

                if (result.deviceStatusChanged()) {

                    System.out.println(
                            "[MQTT] Device status updated to QUARANTINED for: "
                                    + deviceCode
                    );
                }

                // --------------------------------------------
                // ENFORCEMENT GATE
                // --------------------------------------------

                if (result.blocked()) {

                    System.out.println(
                            "[MQTT] BLOCKED: "
                                    + deviceCode
                                    + " - "
                                    + result.reason()
                    );

                    return;
                }

                // --------------------------------------------
                // RESTRICT DECISION
                // --------------------------------------------

                if (result.decision().name().equals("RESTRICT")) {

                    boolean allowMessage =
                            messageThrottle.shouldAccept(
                                    deviceCode,
                                    System.currentTimeMillis(),
                                    RESTRICTED_INTERVAL_MS
                            );

                    if (!allowMessage) {

                        System.out.println(
                                "[MQTT] RESTRICTED: Message ignored due to "
                                        + "publishing limit: "
                                        + deviceCode
                        );

                        eventService.record(
                                deviceCode,
                                "RESTRICTED_THROTTLED",
                                "LOW",
                                "Message ignored because device is in "
                                        + "RESTRICT mode."
                        );

                        return;
                    }

                    System.out.println(
                            "[MQTT] RESTRICT: Message accepted under "
                                    + "reduced frequency for: "
                                    + deviceCode
                    );

                    eventService.record(
                            deviceCode,
                            "RESTRICTED_ACCEPT",
                            "LOW",
                            "Message accepted under RESTRICT policy. Trust="
                                    + result.trustScore()
                                    + ". "
                                    + result.reason()
                    );
                }

                // --------------------------------------------
                // SAVE SENSOR READINGS
                // --------------------------------------------

                deviceRepo.findByDeviceCode(deviceCode)
                        .ifPresent(device -> {

                            Instant deviceTimestamp = timestampMs > 0
                                    ? Instant.ofEpochMilli(timestampMs)
                                    : null;

                            Set<String> skipFields = Set.of(
                                    "deviceCode",
                                    "firmwareHash",
                                    "timestamp"
                            );

                            Iterator<String> fieldNames =
                                    json.fieldNames();

                            while (fieldNames.hasNext()) {

                                String field = fieldNames.next();

                                if (skipFields.contains(field)) {
                                    continue;
                                }

                                JsonNode valueNode = json.get(field);

                                if (!valueNode.isNumber()) {
                                    continue;
                                }

                                SensorReading reading =
                                        new SensorReading();

                                reading.setDevice(device);
                                reading.setMetricType(field);
                                reading.setMetricValue(
                                        valueNode.asDouble()
                                );
                                reading.setReportedFirmwareHash(
                                        reportedHash
                                );
                                reading.setDeviceTimestamp(
                                        deviceTimestamp
                                );
                                reading.setReceivedAt(Instant.now());

                                sensorRepo.save(reading);

                                System.out.println(
                                        "[MQTT] Saved: "
                                                + field
                                                + " = "
                                                + valueNode.asDouble()
                                );
                            }

                            System.out.println(
                                    "[MQTT] Saved readings for: "
                                            + deviceCode
                            );
                        });

            } catch (Exception e) {

                System.err.println(
                        "[MQTT] Processing error: " + e.getMessage()
                );

                if (payload != null) {

                    System.err.println(
                            "[MQTT] Payload was: " + payload
                    );
                }

                e.printStackTrace();
            }
        };
    }

    // ---------------------------------------------------------
    // SENSOR VALUE EXTRACTION
    // ---------------------------------------------------------

    private double getSensorValue(JsonNode json, String fieldName) {

        JsonNode value = json.get(fieldName);

        if (value == null || !value.isNumber()) {
            return Double.NaN;
        }

        return value.asDouble();
    }
}
