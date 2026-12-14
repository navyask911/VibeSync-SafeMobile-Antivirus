package com.vibesync.antivirus.core.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MachineLearningScannerReadinessTest {
    private fun flags(
        trained: Boolean = true,
        validated: Boolean = false,
        productionReady: Boolean = false,
        dummyUntrained: Boolean = false,
        status: String = "research_candidate"
    ) = MachineLearningModelFlags(
        trained = trained,
        validated = validated,
        productionReady = productionReady,
        dummyUntrained = dummyUntrained,
        status = status
    )

    @Test
    fun researchCandidateRequiresTrainedAndUnvalidatedResearchStatus() {
        assertEquals(
            MachineLearningScanner.Availability.RESEARCH_CANDIDATE,
            resolveMachineLearningAvailability(flags())
        )
    }

    @Test
    fun validatedAdvisoryDoesNotRequireProductionReadyFlag() {
        val availability = resolveMachineLearningAvailability(
            flags(validated = true, productionReady = false, status = "validated_advisory")
        )
        assertEquals(MachineLearningScanner.Availability.VALIDATED_ADVISORY, availability)
        assertTrue(availability.supportsProtectionScoring)
    }

    @Test
    fun productionRequiresBothApprovalFlagsAndActiveStatus() {
        val availability = resolveMachineLearningAvailability(
            flags(validated = true, productionReady = true, status = "active")
        )
        assertEquals(MachineLearningScanner.Availability.PRODUCTION, availability)
        assertTrue(availability.supportsProtectionScoring)
    }

    @Test
    fun productionReadyAloneNeverEnablesModel() {
        assertEquals(
            MachineLearningScanner.Availability.UNAVAILABLE,
            resolveMachineLearningAvailability(flags(productionReady = true))
        )
        assertEquals(
            MachineLearningScanner.Availability.UNAVAILABLE,
            resolveMachineLearningAvailability(
                flags(validated = false, productionReady = true, status = "active")
            )
        )
    }

    @Test
    fun validatedFlagAloneDoesNotInferAdvisoryOrProductionStatus() {
        assertEquals(
            MachineLearningScanner.Availability.UNAVAILABLE,
            resolveMachineLearningAvailability(flags(validated = true))
        )
        assertEquals(
            MachineLearningScanner.Availability.UNAVAILABLE,
            resolveMachineLearningAvailability(
                flags(validated = true, status = "research_candidate")
            )
        )
        assertEquals(
            MachineLearningScanner.Availability.UNAVAILABLE,
            resolveMachineLearningAvailability(
                flags(validated = true, productionReady = false, status = "active")
            )
        )
    }

    @Test
    fun contradictoryFlagsAndStatusesFailClosed() {
        val invalidStates = listOf(
            flags(trained = false),
            flags(dummyUntrained = true),
            flags(validated = true, status = "research_candidate"),
            flags(status = "validated_advisory"),
            flags(validated = true, productionReady = true, status = "validated_advisory"),
            flags(validated = true, productionReady = false, status = "active"),
            flags(productionReady = true, status = "active"),
            flags(status = "unknown")
        )
        invalidStates.forEach { state ->
            assertEquals(
                "Unexpected availability for flags=$state",
                MachineLearningScanner.Availability.UNAVAILABLE,
                resolveMachineLearningAvailability(state)
            )
        }
    }

    @Test
    fun everyFlagCombinationAndKnownStatusResolvesToExactlyOneSafeState() {
        val statuses = listOf("research_candidate", "validated_advisory", "active", "unknown")
        for (trained in listOf(false, true)) {
            for (validated in listOf(false, true)) {
                for (productionReady in listOf(false, true)) {
                    for (dummyUntrained in listOf(false, true)) {
                        for (status in statuses) {
                            val state = flags(
                                trained = trained,
                                validated = validated,
                                productionReady = productionReady,
                                dummyUntrained = dummyUntrained,
                                status = status
                            )
                            val expected = when {
                                trained && !dummyUntrained && !validated && !productionReady &&
                                    status == "research_candidate" ->
                                    MachineLearningScanner.Availability.RESEARCH_CANDIDATE

                                trained && !dummyUntrained && validated && !productionReady &&
                                    status == "validated_advisory" ->
                                    MachineLearningScanner.Availability.VALIDATED_ADVISORY

                                trained && !dummyUntrained && validated && productionReady &&
                                    status == "active" ->
                                    MachineLearningScanner.Availability.PRODUCTION

                                else -> MachineLearningScanner.Availability.UNAVAILABLE
                            }
                            assertEquals("Unexpected state for flags=$state", expected,
                                resolveMachineLearningAvailability(state))
                        }
                    }
                }
            }
        }
    }

    @Test
    fun onlyValidatedAdvisoryAndProductionStatesPermitProtectionScoring() {
        assertFalse(MachineLearningScanner.Availability.UNAVAILABLE.supportsProtectionScoring)
        assertFalse(MachineLearningScanner.Availability.RESEARCH_CANDIDATE.supportsProtectionScoring)
        assertTrue(MachineLearningScanner.Availability.VALIDATED_ADVISORY.supportsProtectionScoring)
        assertTrue(MachineLearningScanner.Availability.PRODUCTION.supportsProtectionScoring)
    }
}
