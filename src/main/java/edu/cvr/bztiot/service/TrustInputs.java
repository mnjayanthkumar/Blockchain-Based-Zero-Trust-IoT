
package edu.cvr.bztiot.service;

public class TrustInputs {

    // Identity factor
    private final boolean hasEverAuthenticated;
    private final int authFailureCount;
    private final long minutesSinceLastAuth;

    // Behavioral factor
    private final boolean rateLimitExceeded;
    private final boolean replayDetected;
    private final boolean unauthorizedTopicAttempted;
    private final int sensorAnomalyCount;

    // Historical factor
    private final int recentViolationCount;

    // Security state factor
    private final boolean revoked;
    private final boolean quarantined;
    private final boolean firmwareHashMismatch;

    // Metadata
    private final String deviceCode;

    private TrustInputs(Builder b) {
        this.deviceCode = b.deviceCode;
        this.hasEverAuthenticated = b.hasEverAuthenticated;
        this.authFailureCount = b.authFailureCount;
        this.minutesSinceLastAuth = b.minutesSinceLastAuth;
        this.rateLimitExceeded = b.rateLimitExceeded;
        this.replayDetected = b.replayDetected;
        this.unauthorizedTopicAttempted = b.unauthorizedTopicAttempted;
        this.sensorAnomalyCount = b.sensorAnomalyCount;
        this.recentViolationCount = b.recentViolationCount;
        this.revoked = b.revoked;
        this.quarantined = b.quarantined;
        this.firmwareHashMismatch = b.firmwareHashMismatch;
    }

    public String getDeviceCode() {
        return deviceCode;
    }

    public boolean hasEverAuthenticated() {
        return hasEverAuthenticated;
    }

    public int getAuthFailureCount() {
        return authFailureCount;
    }

    public long getMinutesSinceLastAuth() {
        return minutesSinceLastAuth;
    }

    public boolean isRateLimitExceeded() {
        return rateLimitExceeded;
    }

    public boolean isReplayDetected() {
        return replayDetected;
    }

    public boolean isUnauthorizedTopicAttempted() {
        return unauthorizedTopicAttempted;
    }

    public int getSensorAnomalyCount() {
        return sensorAnomalyCount;
    }

    public int getRecentViolationCount() {
        return recentViolationCount;
    }

    public boolean isRevoked() {
        return revoked;
    }

    public boolean isQuarantined() {
        return quarantined;
    }

    public boolean isFirmwareHashMismatch() {
        return firmwareHashMismatch;
    }

    public static Builder forDevice(String deviceCode) {
        return new Builder(deviceCode);
    }

    public static final class Builder {

        private final String deviceCode;

        private boolean hasEverAuthenticated = false;
        private int authFailureCount = 0;
        private long minutesSinceLastAuth = Long.MAX_VALUE;

        private boolean rateLimitExceeded = false;
        private boolean replayDetected = false;
        private boolean unauthorizedTopicAttempted = false;
        private int sensorAnomalyCount = 0;

        private int recentViolationCount = 0;

        private boolean revoked = false;
        private boolean quarantined = false;
        private boolean firmwareHashMismatch = false;

        private Builder(String deviceCode) {
            this.deviceCode = deviceCode;
        }

        public Builder authenticated(
                boolean everAuthenticated,
                int failures,
                long minutesSince) {

            this.hasEverAuthenticated = everAuthenticated;
            this.authFailureCount = failures;
            this.minutesSinceLastAuth = minutesSince;
            return this;
        }

        public Builder rateLimitExceeded(boolean exceeded) {
            this.rateLimitExceeded = exceeded;
            return this;
        }

        public Builder replayDetected(boolean detected) {
            this.replayDetected = detected;
            return this;
        }

        public Builder unauthorizedTopicAttempted(boolean attempted) {
            this.unauthorizedTopicAttempted = attempted;
            return this;
        }

        public Builder sensorAnomalies(int count) {
            this.sensorAnomalyCount = Math.max(0, count);
            return this;
        }

        public Builder recentViolations(int count) {
            this.recentViolationCount = count;
            return this;
        }

        public Builder deviceStatus(
                boolean revoked,
                boolean quarantined) {

            this.revoked = revoked;
            this.quarantined = quarantined;
            return this;
        }

        public Builder firmwareHashMismatch(boolean mismatch) {
            this.firmwareHashMismatch = mismatch;
            return this;
        }

        public TrustInputs build() {
            return new TrustInputs(this);
        }
    }
}
