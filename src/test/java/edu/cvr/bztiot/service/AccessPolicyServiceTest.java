
package edu.cvr.bztiot.service;

import edu.cvr.bztiot.model.AccessDecision;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import static org.junit.jupiter.api.Assertions.*;

class AccessPolicyServiceTest {

    private AccessPolicyService policyService;

    @BeforeEach
    void setUp() {
        policyService = new AccessPolicyService();

        ReflectionTestUtils.setField(
                policyService, "allowThreshold", 80);

        ReflectionTestUtils.setField(
                policyService, "restrictThreshold", 60);

        ReflectionTestUtils.setField(
                policyService, "quarantineThreshold", 40);
    }

    @Test
    void shouldAllowAccessWhenTrustScoreIs85() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 0)
                .deviceStatus(false, false)
                .build();

        AccessPolicyService.DecisionResult result =
                policyService.decide(inputs, 85);

        assertEquals(AccessDecision.ALLOW, result.decision());
        assertFalse(result.enforced());
    }

    @Test
    void shouldRestrictAccessWhenTrustScoreIs77() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 0)
                .deviceStatus(false, false)
                .build();

        AccessPolicyService.DecisionResult result =
                policyService.decide(inputs, 77);

        assertEquals(AccessDecision.RESTRICT, result.decision());
        assertTrue(result.enforced());
    }

    @Test
    void shouldQuarantineAccessWhenTrustScoreIs50() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 0)
                .deviceStatus(false, false)
                .build();

        AccessPolicyService.DecisionResult result =
                policyService.decide(inputs, 50);

        assertEquals(AccessDecision.QUARANTINE, result.decision());
        assertTrue(result.enforced());
    }

    @Test
    void shouldDenyAccessWhenTrustScoreIsBelow40() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 0)
                .deviceStatus(false, false)
                .build();

        AccessPolicyService.DecisionResult result =
                policyService.decide(inputs, 30);

        assertEquals(AccessDecision.DENY, result.decision());
        assertTrue(result.blocks());
        assertTrue(result.enforced());
    }

    @Test
    void shouldDenyAccessWhenDeviceIsRevoked() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 0)
                .deviceStatus(true, false)
                .build();

        AccessPolicyService.DecisionResult result =
                policyService.decide(inputs, 100);

        assertEquals(AccessDecision.DENY, result.decision());
        assertTrue(result.blocks());
        assertTrue(result.enforced());
    }

    @Test
    void shouldDenyAccessWhenReplayAttackIsDetected() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 0)
                .replayDetected(true)
                .deviceStatus(false, false)
                .build();

        AccessPolicyService.DecisionResult result =
                policyService.decide(inputs, 100);

        assertEquals(AccessDecision.DENY, result.decision());
        assertTrue(result.blocks());
        assertTrue(result.enforced());
    }

    @Test
    void shouldQuarantineDeviceWhenFirmwareHashMismatchIsDetected() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 0)
                .firmwareHashMismatch(true)
                .deviceStatus(false, false)
                .build();

        AccessPolicyService.DecisionResult result =
                policyService.decide(inputs, 100);

        assertEquals(AccessDecision.QUARANTINE, result.decision());
        assertTrue(result.blocks());
        assertTrue(result.enforced());
    }

    @Test
    void shouldQuarantineAlreadyQuarantinedDevice() {
        TrustInputs inputs = TrustInputs
                .forDevice("TEST_DEVICE")
                .authenticated(true, 0, 0)
                .deviceStatus(false, true)
                .build();

        AccessPolicyService.DecisionResult result =
                policyService.decide(inputs, 100);

        assertEquals(AccessDecision.QUARANTINE, result.decision());
        assertTrue(result.blocks());
        assertTrue(result.enforced());
    }
}
