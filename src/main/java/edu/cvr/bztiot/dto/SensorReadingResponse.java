
package edu.cvr.bztiot.dto;

import java.time.Instant;

public record SensorReadingResponse(
        String metricType,
        Double metricValue,
        Instant deviceTimestamp,
        Instant receivedAt
) {
}

