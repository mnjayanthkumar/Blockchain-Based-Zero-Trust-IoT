
package edu.cvr.bztiot.controller;

import edu.cvr.bztiot.dto.SensorReadingResponse;
import edu.cvr.bztiot.model.Device;
import edu.cvr.bztiot.repository.DeviceRepository;
import edu.cvr.bztiot.repository.SensorReadingRepository;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/sensors")
public class SensorController {

    private final DeviceRepository deviceRepository;
    private final SensorReadingRepository sensorReadingRepository;

    public SensorController(
            DeviceRepository deviceRepository,
            SensorReadingRepository sensorReadingRepository) {
        this.deviceRepository = deviceRepository;
        this.sensorReadingRepository = sensorReadingRepository;
    }

    @GetMapping("/{deviceCode}")
    public ResponseEntity<List<SensorReadingResponse>> getSensorReadings(
            @PathVariable String deviceCode) {

        Device device = deviceRepository.findByDeviceCode(deviceCode)
                .orElse(null);

        if (device == null) {
            return ResponseEntity.notFound().build();
        }

        List<SensorReadingResponse> readings =
                sensorReadingRepository
                        .findTop50ByDeviceOrderByReceivedAtDesc(device)
                        .stream()
                        .map(reading -> new SensorReadingResponse(
                                reading.getMetricType(),
                                reading.getMetricValue(),
                                reading.getDeviceTimestamp(),
                                reading.getReceivedAt()
                        ))
                        .toList();

        return ResponseEntity.ok(readings);
    }
}

