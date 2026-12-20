package edu.cvr.bztiot;

import edu.cvr.bztiot.config.DeviceMessageThrottle;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DeviceMessageThrottleTest {

    @Test
    void shouldAcceptOnlyOneMessageEveryTenSeconds() {

        DeviceMessageThrottle throttle =
                new DeviceMessageThrottle();

        String device = "TEST_DEVICE";
        long interval = 10000;

        assertTrue(throttle.shouldAccept(device, 0, interval));
        assertFalse(throttle.shouldAccept(device, 5000, interval));
        assertFalse(throttle.shouldAccept(device, 9000, interval));
        assertTrue(throttle.shouldAccept(device, 10000, interval));
        assertFalse(throttle.shouldAccept(device, 15000, interval));
        assertTrue(throttle.shouldAccept(device, 20000, interval));
    }

    @Test
    void shouldTrackDevicesIndependently() {

        DeviceMessageThrottle throttle =
                new DeviceMessageThrottle();

        long interval = 10000;

        assertTrue(throttle.shouldAccept("DEVICE_A", 0, interval));
        assertTrue(throttle.shouldAccept("DEVICE_B", 0, interval));

        assertFalse(throttle.shouldAccept("DEVICE_A", 5000, interval));
        assertTrue(throttle.shouldAccept("DEVICE_B", 10000, interval));
    }
}
