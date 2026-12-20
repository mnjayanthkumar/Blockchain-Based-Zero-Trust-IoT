
package edu.cvr.bztiot.service;

import edu.cvr.bztiot.model.Device;
import edu.cvr.bztiot.model.SecurityEvent;
import edu.cvr.bztiot.repository.DeviceRepository;
import edu.cvr.bztiot.repository.SecurityEventRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AuthenticationService {

    private static final long CHALLENGE_TTL_SECONDS = 60;
    private static final int HIGH_SEVERITY_FAILURE_THRESHOLD = 3;

    private final DeviceRepository deviceRepository;
    private final SecurityEventRepository eventRepository;

    private final ConcurrentHashMap<String, PendingChallenge> pendingChallenges =
            new ConcurrentHashMap<>();

    public AuthenticationService(DeviceRepository deviceRepository,
                                 SecurityEventRepository eventRepository) {
        this.deviceRepository = deviceRepository;
        this.eventRepository = eventRepository;
    }

    // Generate a one-time challenge for a registered device.
    public byte[] generateChallenge(String deviceCode) {

        if (deviceRepository.findByDeviceCode(deviceCode).isEmpty()) {
            return null;
        }

        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);

        PendingChallenge challenge = new PendingChallenge(nonce, Instant.now());

        pendingChallenges.put(deviceCode, challenge);

        return nonce;
    }

    // Verify the device's ECDSA challenge response.
    @Transactional
    public boolean verifyResponse(String deviceCode, byte[] signature) {

        // Step 1: Check device registration.
        Optional<Device> deviceOpt =
                deviceRepository.findByDeviceCode(deviceCode);

        if (deviceOpt.isEmpty()) {
            recordEvent(
                    deviceCode,
                    "AUTH_FAILED",
                    "HIGH",
                    "Authentication attempt from unknown device.",
                    null,
                    null,
                    "DENY"
            );
            return false;
        }

        Device device = deviceOpt.get();

        int scoreBefore =
                device.getTrustScore() != null ? device.getTrustScore() : 50;

        // Step 2: Validate the pending challenge.
        PendingChallenge pending = pendingChallenges.remove(deviceCode);

        if (pending == null) {
            recordEvent(
                    deviceCode,
                    "AUTH_FAILED",
                    "MEDIUM",
                    "No pending challenge found or challenge already consumed.",
                    scoreBefore,
                    scoreBefore,
                    "DENY"
            );
            return false;
        }

        long ageSeconds =
                Instant.now().getEpochSecond()
                        - pending.createdAt().getEpochSecond();

        if (ageSeconds > CHALLENGE_TTL_SECONDS) {
            recordEvent(
                    deviceCode,
                    "CHALLENGE_EXPIRED",
                    "LOW",
                    "Challenge expired after " + ageSeconds + " seconds.",
                    scoreBefore,
                    scoreBefore,
                    "DENY"
            );
            return false;
        }

        // Step 3: Verify the ECDSA signature.
        boolean valid;

        try {
            PublicKey publicKey = decodePublicKey(device.getPublicKey());

            Signature verifier =
                    Signature.getInstance("SHA256withECDSA");

            verifier.initVerify(publicKey);
            verifier.update(pending.nonce());

            valid = verifier.verify(signature);

        } catch (Exception e) {

            recordEvent(
                    deviceCode,
                    "AUTH_FAILED",
                    "MEDIUM",
                    "Signature verification error: "
                            + e.getClass().getSimpleName(),
                    scoreBefore,
                    scoreBefore,
                    "DENY"
            );

            return false;
        }

        // Step 4: Update authentication-related information.
        if (valid) {

            // The Zero Trust engine recalculates the composite trust score.
            device.setLastAuthAt(Instant.now());
            device.setAuthFailureCount(0);

            deviceRepository.save(device);

            recordEvent(
                    deviceCode,
                    "AUTH_SUCCESS",
                    "INFO",
                    "Challenge-response authentication succeeded. "
                            + "Authentication state updated. "
                            + "Composite trust score will be evaluated separately.",
                    scoreBefore,
                    scoreBefore,
                    "ALLOW"
            );

        } else {

            // getAuthFailureCount() returns primitive int.
            int previousFailures = device.getAuthFailureCount();

            int failures = previousFailures + 1;

            // Keep the failure count for identity-risk evaluation.
            // Do not directly modify the composite trust score.
            device.setAuthFailureCount(failures);

            deviceRepository.save(device);

            String severity =
                    failures >= HIGH_SEVERITY_FAILURE_THRESHOLD
                            ? "HIGH"
                            : "MEDIUM";

            recordEvent(
                    deviceCode,
                    "AUTH_FAILED",
                    severity,
                    "Invalid signature. Consecutive failure #" + failures
                            + ". Authentication rejected.",
                    scoreBefore,
                    scoreBefore,
                    "DENY"
            );
        }

        return valid;
    }

    // Decode the registered Base64-encoded EC public key.
    private PublicKey decodePublicKey(String base64Key) throws Exception {

        String stripped = base64Key
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");

        byte[] keyBytes = Base64.getDecoder().decode(stripped);

        KeyFactory keyFactory = KeyFactory.getInstance("EC");

        return keyFactory.generatePublic(
                new X509EncodedKeySpec(keyBytes)
        );
    }

    // Record security events.
    private void recordEvent(
            String deviceCode,
            String eventType,
            String severity,
            String detail,
            Integer scoreBefore,
            Integer scoreAfter,
            String decision) {

        SecurityEvent event = new SecurityEvent();

        event.setDeviceCode(deviceCode);
        event.setEventType(eventType);
        event.setSeverity(severity);
        event.setDetail(detail);
        event.setTrustScoreBefore(scoreBefore);
        event.setTrustScoreAfter(scoreAfter);
        event.setAccessDecision(decision);
        event.setCreatedAt(Instant.now());

        eventRepository.save(event);
    }

    private record PendingChallenge(byte[] nonce, Instant createdAt) {}
}
