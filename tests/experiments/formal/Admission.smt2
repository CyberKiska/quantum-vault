; Finite public admission model. NONE is the transparent carrier's lack of a
; QVCS suite code. TWO is the disabled research code; UNKNOWN groups the rest.
(set-logic ALL)
(declare-datatype Carrier ((QVCT) (QVCS)))
(declare-datatype Suite ((NONE) (ONE) (TWO) (UNKNOWN)))
(declare-datatype Floor ((TRANSPARENT) (SEALED)))
(declare-const carrier Carrier)
(declare-const suite Suite)
(declare-const floor Floor)
(declare-const pinnedCohort Bool)
(declare-const cohortStateJoin Bool)
(declare-const pinnedProfile Bool)
(declare-const privateKeyAvailable Bool)
(define-fun admittedHeader () Bool
  (or (and (= carrier QVCT) (= suite NONE)) (and (= carrier QVCS) (= suite ONE))))
(define-fun mayOpenCarrier () Bool (and (= carrier QVCS) admittedHeader privateKeyAvailable))
(define-fun floorPass () Bool (or (= floor TRANSPARENT) (= carrier QVCS)))
(define-fun mayCount () Bool (and admittedHeader pinnedCohort cohortStateJoin pinnedProfile floorPass))
; An honest transparent capsule may count when the committed floor permits it.
(push)(assert (and mayCount (= carrier QVCT)))(check-sat)(pop)
; The floor and transitive joins guard counting, after outer carrier opening.
(push)(assert (and mayCount (= floor SEALED) (= carrier QVCT)))(check-sat)(pop)
(push)(assert (and mayCount (not (and pinnedCohort cohortStateJoin pinnedProfile))))(check-sat)(pop)
(push)(assert (and mayOpenCarrier (or (= suite TWO) (= suite UNKNOWN))))(check-sat)(pop)
; Mutants: omit the floor; treat any QVCS code as eligible for secret work.
(push)(assert (and admittedHeader pinnedCohort cohortStateJoin pinnedProfile (= floor SEALED) (= carrier QVCT)))(check-sat)(pop)
(push)(assert (and (= carrier QVCS) (= suite TWO) privateKeyAvailable))(check-sat)(pop)
; A sealed header can be opened before the inner state has been authenticated.
(push)(assert (and mayOpenCarrier (not pinnedCohort)))(check-sat)(pop)
; Design model only. Assume a robust two-input combiner, collision resistance
; of all serialized bindings, and ideal independently compromised families.
(declare-const breakMlKem Bool)
(declare-const breakHqc Bool)
(define-fun compositeKnown () Bool (and breakMlKem breakHqc))
(push)(assert (and compositeKnown (xor breakMlKem breakHqc)))(check-sat)(pop)
(push)(assert (and compositeKnown breakMlKem breakHqc))(check-sat)(pop)
; Mutant: an OR opening path restores single-family compromise.
(push)(assert (and (or breakMlKem breakHqc) (xor breakMlKem breakHqc)))(check-sat)(pop)
; A successor with an exact suite pin must reject any changed suite code.
(declare-const trustedSuite Suite)
(define-fun pinnedSuccessor () Bool (and pinnedCohort cohortStateJoin (= trustedSuite suite)))
(push)(assert (and pinnedSuccessor (distinct trustedSuite suite)))(check-sat)(pop)
; Mutant: drop the exact code from the pin; the mismatching pair is reachable.
(push)(assert (and pinnedCohort cohortStateJoin (= trustedSuite TWO) (= suite ONE)))(check-sat)(pop)
