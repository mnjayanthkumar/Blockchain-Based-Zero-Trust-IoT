
package edu.cvr.bztiot.config;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class DeviceMessageThrottle {

    private final Map<String, Long> lastAccepted =
            new ConcurrentHashMap<>();

    public boolean shouldAccept(
            String deviceCode,
            long currentTime,
            long intervalMs
    ) {
        synchronized (lastAccepted) {

            Long previousTime = lastAccepted.get(deviceCode);

            if (previousTime == null ||
                    currentTime - previousTime >= intervalMs) {

                lastAccepted.put(deviceCode, currentTime);
                return true;
            }

            return false;
        }
    }
}
