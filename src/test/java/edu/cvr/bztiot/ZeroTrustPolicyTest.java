package edu.cvr.bztiot;

import edu.cvr.bztiot.model.AccessDecision;
import edu.cvr.bztiot.service.AccessPolicyService;
import edu.cvr.bztiot.service.RiskScoreCalculator;
import edu.cvr.bztiot.service.TrustInputs;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
class ZeroTrustPolicyTest {

    @Autowired
    private RiskScoreCalculator calculator;

    @Autowired
    private AccessPolicyService policyService;

    @Test
    void shouldRestrictDeviceWithTrustScore79() {

        TrustInputs inputs = TrustInputs.forDevice("TEST_DEVICE")
                .authenticated(true, 0, 10)
                .rateLimitExceeded(true)
                .recentViolations(3)
                .deviceStatus(false, false)
                .build();

        RiskScoreCalculator.TrustComponents result =
                calculator.calculate(inputs);

        AccessPolicyService.DecisionResult decision =
                policyService.decide(inputs, result.trustScore());

        assertEquals(100, result.identityScore());
        assertEquals(60, result.behavioralScore());
        assertEquals(25, result.historicalScore());
        assertEquals(100, result.securityStateScore());

        assertEquals(77, result.trustScore());
        assertEquals(AccessDecision.RESTRICT, decision.decision());
        assertFalse(decision.blocks());
        assertTrue(decision.isRestrict());

        System.out.println("Trust score: " + result.trustScore());
        System.out.println("Decision: " + decision.decision());
        System.out.println("Reason: " + decision.reason());
    }
}
