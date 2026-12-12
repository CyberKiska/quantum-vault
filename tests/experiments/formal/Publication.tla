---------------------------- MODULE Publication ----------------------------
EXTENDS Naturals
CONSTANTS Pins, Mutant
VARIABLES phase, authenticated, index, stage, visible, linked, checked,
          complete, flushed, durable, delivered, owner
vars == <<phase, authenticated, index, stage, visible, linked, checked,
          complete, flushed, durable, delivered, owner>>
Last == IF Pins THEN 5 ELSE 1
Files == 1..Last
Init == /\ phase = "input" /\ authenticated = FALSE /\ index = 1 /\ stage = FALSE
        /\ visible = {} /\ linked = {} /\ checked = {} /\ complete = FALSE
        /\ flushed = {} /\ durable = {} /\ delivered = FALSE /\ owner = "writer"
Authenticate == /\ phase = "input" /\ phase' = "ready" /\ authenticated' = TRUE
                /\ UNCHANGED <<index, stage, visible, linked, checked, complete,
                               flushed, durable, delivered, owner>>
BeginStage == /\ (phase = "ready" \/ (Mutant = 1 /\ phase = "input"))
              /\ stage' = TRUE /\ phase' = "staged"
              /\ UNCHANGED <<authenticated, index, visible, linked, checked,
                             complete, flushed, durable, delivered, owner>>
FileSync == /\ phase = "staged" /\ phase' = "flushed" /\ flushed' = flushed \cup {index}
            /\ UNCHANGED <<authenticated, index, stage, visible, linked, checked,
                           complete, durable, delivered, owner>>
Link == /\ (phase = "flushed" \/ (Mutant = 5 /\ phase = "staged")) /\ index \notin visible
        /\ visible' = visible \cup {index} /\ linked' = linked \cup {index}
        /\ phase' = "linked"
        /\ UNCHANGED <<authenticated, index, stage, checked, complete,
                       flushed, durable, delivered, owner>>
DirSync == /\ phase = "linked" /\ phase' = "synced" /\ durable' = durable \cup {index}
           /\ UNCHANGED <<authenticated, index, stage, visible, linked, checked,
                          complete, flushed, delivered, owner>>
Clean == /\ (phase = "synced" \/ (Mutant = 6 /\ phase = "linked"))
         /\ phase' = "readback" /\ stage' = FALSE
         /\ UNCHANGED <<authenticated, index, visible, linked, checked,
                        complete, flushed, durable, delivered, owner>>
Readback == /\ phase = "readback" /\ checked' = checked \cup {index}
            /\ IF index = Last \/ (Mutant = 2 /\ Pins /\ index = 4)
               THEN /\ phase' = "finalCheck" /\ UNCHANGED index
               ELSE /\ phase' = IF Pins /\ index = 3 /\ Mutant # 4 THEN "delivery" ELSE "ready"
                    /\ index' = index + 1
            /\ UNCHANGED <<authenticated, stage, visible, linked, complete,
                           flushed, durable, delivered, owner>>
Delivery == /\ phase = "delivery" /\ phase' = "ready" /\ delivered' = TRUE
            /\ UNCHANGED <<authenticated, index, stage, visible, linked, checked,
                           complete, flushed, durable, owner>>
Finish == /\ phase = "finalCheck" /\ phase' = "done" /\ complete' = TRUE
          /\ UNCHANGED <<authenticated, index, stage, visible, linked, checked,
                         flushed, durable, delivered, owner>>
Stop == /\ phase \notin {"done", "stopped"} /\ phase' = "stopped" /\ owner' = "none"
        /\ UNCHANGED <<authenticated, index, stage, visible, linked, checked,
                       complete, flushed, durable, delivered>>
ClaimOrphan == /\ stage /\ (owner = "none" \/ (Mutant = 7 /\ owner = "writer"))
               /\ owner' \in {"cleaner1", "cleaner2"}
               /\ UNCHANGED <<phase, authenticated, index, stage, visible, linked, checked,
                              complete, flushed, durable, delivered>>
CleanOrphan == /\ owner \in {"cleaner1", "cleaner2"} /\ stage /\ stage' = FALSE
               /\ owner' = "none"
               /\ visible' = IF Mutant = 3 THEN visible \ {index} ELSE visible
               /\ UNCHANGED <<phase, authenticated, index, linked, checked, complete,
                              flushed, durable, delivered>>
\* Cold retry in the same namespace is modelled only when nothing was linked.
Restart == /\ phase = "stopped" /\ ~stage /\ visible = {}
           /\ phase' = "input" /\ owner' = "writer" /\ authenticated' = FALSE
           /\ flushed' = {} /\ UNCHANGED <<index, stage, visible, linked, checked,
                                           complete, durable, delivered>>
Next == Authenticate \/ BeginStage \/ FileSync \/ Link \/ DirSync \/ Clean \/ Readback
        \/ Delivery \/ Finish \/ Stop \/ ClaimOrphan \/ CleanOrphan \/ Restart
Spec == Init /\ [][Next]_vars
AuthenticatedStage == stage \/ visible # {} => authenticated
LinkPreserved == visible = linked
CheckOrder == checked \subseteq visible /\ visible \subseteq Files
FlushedBeforeLink == visible \subseteq flushed
SyncedBeforeReadback == checked \subseteq durable
CompleteSet == complete => checked = Files /\ ~stage
DeliveryBeforePins == Pins /\ 4 \in visible => delivered /\ 1..3 \subseteq checked
SecondPinOrder == Pins /\ 5 \in visible => 4 \in checked
ExclusiveCleanup == owner \in {"cleaner1", "cleaner2"} => phase = "stopped"
\* A deliberately false invariant checks that each honest job can finish.
NeverComplete == ~complete
=============================================================================
