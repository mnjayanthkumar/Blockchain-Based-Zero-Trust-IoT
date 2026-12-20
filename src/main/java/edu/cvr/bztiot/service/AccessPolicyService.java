
package edu.cvr.bztiot.service;

import edu.cvr.bztiot.model.AccessDecision;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class AccessPolicyService {

    @Value("${trust.threshold.allow:80}")
    private int allowThreshold;

    @Value("${trust.threshold.restrict:60}")
    private int restrictThreshold;

    @Value("${trust.threshold.quarantine:40}")
    private int quarantineThreshold;

    public DecisionResult decide(TrustInputs inputs, int trustScore) {

        // Hard Gate 1: Revoked device
        if (inputs.isRevoked()) {
            return new DecisionResult(
                AccessDecision.DENY,
                "HARD GATE: Device is REVOKED. All access denied.",
                true
            );
        }

        // Hard Gate 2: Replay attack
        if (inputs.isReplayDetected()) {
            return new DecisionResult(
                AccessDecision.DENY,
                "HARD GATE: Replay attack detected. Message rejected.",
                true
            );
        }

        // Hard Gate 3: Firmware mismatch
        if (inputs.isFirmwareHashMismatch()) {
            return new DecisionResult(
                AccessDecision.QUARANTINE,
                "HARD GATE: Firmware hash mismatch detected. Device quarantined.",
                true
            );
        }

        // Hard Gate 4: Already quarantined device
        if (inputs.isQuarantined()) {
            return new DecisionResult(
                AccessDecision.QUARANTINE,
                "HARD GATE: Device is QUARANTINED. Administrator action required.",
                true
            );
        }

        // Score-based policy
        if (trustScore >= allowThreshold) {
            return new DecisionResult(
                AccessDecision.ALLOW,
                buildReason("ALLOW", trustScore, allowThreshold, inputs),
                false
            );
        }

        if (trustScore >= restrictThreshold) {
            return new DecisionResult(
                AccessDecision.RESTRICT,
                buildReason("RESTRICT", trustScore, restrictThreshold, inputs),
                true
            );
        }

        if (trustScore >= quarantineThreshold) {
            return new DecisionResult(
                AccessDecision.QUARANTINE,
                buildReason("QUARANTINE", trustScore, quarantineThreshold, inputs),
                true
            );
        }

        return new DecisionResult(
            AccessDecision.DENY,
            buildReason("DENY", trustScore, quarantineThreshold, inputs),
            true
        );
    }

    private String buildReason(
            String decision,
            int score,
            int threshold,
            TrustInputs inputs) {

        StringBuilder sb = new StringBuilder();

        sb.append(decision)
          .append(": trust=")
          .append(score)
          .append(" (threshold=")
          .append(threshold)
          .append(").");

        if (inputs.isRateLimitExceeded()) {
            sb.append(" Rate limit exceeded.");
        }

        if (inputs.isFirmwareHashMismatch()) {
            sb.append(" Firmware hash mismatch.");
        }

        if (inputs.isUnauthorizedTopicAttempted()) {
            sb.append(" Unauthorized topic attempt.");
        }

        if (inputs.getAuthFailureCount() > 0) {
            sb.append(" Auth failures=")
              .append(inputs.getAuthFailureCount())
              .append(".");
        }

        if (inputs.getRecentViolationCount() > 0) {
            sb.append(" Recent violations=")
              .append(inputs.getRecentViolationCount())
              .append(".");
        }

        return sb.toString();
    }

    public record DecisionResult(
            AccessDecision decision,
            String reason,
            boolean enforced
    ) {
        public boolean blocks() {
            return decision == AccessDecision.QUARANTINE
                    || decision == AccessDecision.DENY;
        }

        public boolean isAllow() {
            return decision == AccessDecision.ALLOW;
        }

        public boolean isRestrict() {
            return decision == AccessDecision.RESTRICT;
        }
    }
}
