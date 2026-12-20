
package edu.cvr.bztiot.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class RiskScoreCalculator {

    @Value("${trust.weight.identity:0.35}")
    private double w1;

    @Value("${trust.weight.behavioral:0.30}")
    private double w2;

    @Value("${trust.weight.historical:0.15}")
    private double w3;

    @Value("${trust.weight.security-state:0.20}")
    private double w4;

    @Value("${trust.sensor.anomaly-penalty:20}")
    private int sensorAnomalyPenalty;

    public record TrustComponents(
            int identityScore,
            int behavioralScore,
            int historicalScore,
            int securityStateScore,
            int trustScore,
            String explanation
    ) {}

    // Main trust-score calculation
    public TrustComponents calculate(TrustInputs inputs) {

        int I = computeIdentityScore(inputs);
        int B = computeBehavioralScore(inputs);
        int H = computeHistoricalScore(inputs);
        int S = computeSecurityStateScore(inputs);

        double T = w1 * I + w2 * B + w3 * H + w4 * S;

        // A revoked device must always have trust score zero.
        int trustScore;

        if (inputs.isRevoked()) {
            trustScore = 0;
        } else {
            trustScore = (int) Math.round(
                    Math.max(0.0, Math.min(100.0, T))
            );
        }

        String explanation =
                buildExplanation(I, B, H, S, trustScore, inputs);

        return new TrustComponents(
                I, B, H, S, trustScore, explanation
        );
    }

    // Factor I: Identity and authentication
    int computeIdentityScore(TrustInputs inputs) {

        int failures = inputs.getAuthFailureCount();

        if (failures >= 5) return 0;
        if (failures >= 3) return 20;
        if (failures >= 1) return 50;

        if (!inputs.hasEverAuthenticated()) return 10;

        long minutesSince = inputs.getMinutesSinceLastAuth();

        if (minutesSince < 30) return 100;
        if (minutesSince < 60) return 85;
        if (minutesSince < 120) return 70;

        return 55;
    }

    // Factor B: Behavioural trust
    int computeBehavioralScore(TrustInputs inputs) {

        int score = 100;

        if (inputs.isRateLimitExceeded()) {
            score -= 40;
        }

        if (inputs.isReplayDetected()) {
            score -= 50;
        }

        if (inputs.isUnauthorizedTopicAttempted()) {
            score -= 30;
        }

        // Deduct points for anomalous sensor readings.
        int anomalyCount = Math.max(
                0,
                Math.min(inputs.getSensorAnomalyCount(), 3)
        );

        score -= anomalyCount * sensorAnomalyPenalty;

        return Math.max(0, score);
    }

    // Factor H: Historical trust
    int computeHistoricalScore(TrustInputs inputs) {

        int violations = inputs.getRecentViolationCount();

        if (violations == 0) return 100;
        if (violations == 1) return 75;
        if (violations == 2) return 50;
        if (violations <= 5) return 25;

        return 0;
    }

    // Factor S: Current security state
    int computeSecurityStateScore(TrustInputs inputs) {

        if (inputs.isRevoked()) return 0;
        if (inputs.isQuarantined()) return 10;
        if (inputs.isFirmwareHashMismatch()) return 30;

        return 100;
    }

    // Explanation for security audit history
    private String buildExplanation(
            int I,
            int B,
            int H,
            int S,
            int T,
            TrustInputs in) {

        return String.format(
                "T=%.0f*(I=%d) + %.0f*(B=%d) + "
                        + "%.0f*(H=%d) + %.0f*(S=%d) = %d | "
                        + "auth=%s failures=%d minSince=%s | "
                        + "rate=%s replay=%s topic=%s | "
                        + "sensorAnomalies=%d | "
                        + "violations=%d | revoked=%s "
                        + "quarantined=%s firmwareMismatch=%s",

                w1 * 100, I,
                w2 * 100, B,
                w3 * 100, H,
                w4 * 100, S,
                T,

                in.hasEverAuthenticated(),
                in.getAuthFailureCount(),

                in.getMinutesSinceLastAuth() == Long.MAX_VALUE
                        ? "never"
                        : in.getMinutesSinceLastAuth() + "m",

                in.isRateLimitExceeded(),
                in.isReplayDetected(),
                in.isUnauthorizedTopicAttempted(),

                in.getSensorAnomalyCount(),

                in.getRecentViolationCount(),

                in.isRevoked(),
                in.isQuarantined(),
                in.isFirmwareHashMismatch()
        );
    }
}
