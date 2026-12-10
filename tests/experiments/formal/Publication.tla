---------------------------- MODULE Publication ----------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Pins, Mutant
VARIABLES phase, authenticated, index, stage, visible, linked, checked, complete
vars == <<phase, authenticated, index, stage, visible, linked, checked, complete>>
Last == IF Pins THEN 5 ELSE 1
Files == 1..Last
Init == /\ phase = "input" /\ authenticated = FALSE /\ index = 1 /\ stage = FALSE
        /\ visible = {} /\ linked = {} /\ checked = {} /\ complete = FALSE
Authenticate == /\ phase = "input" /\ phase' = "ready" /\ authenticated' = TRUE
                /\ UNCHANGED <<index, stage, visible, linked, checked, complete>>
BeginStage == /\ (phase = "ready" \/ (Mutant = 1 /\ phase = "input"))
              /\ stage' = TRUE /\ phase' = "staged"
              /\ UNCHANGED <<authenticated, index, visible, linked, checked, complete>>
Link == /\ phase = "staged" /\ index \notin visible
        /\ visible' = visible \cup {index} /\ linked' = linked \cup {index}
        /\ phase' = "linked" /\ UNCHANGED <<authenticated, index, stage, checked, complete>>
Sync == /\ phase = "linked" /\ phase' = "synced"
        /\ UNCHANGED <<authenticated, index, stage, visible, linked, checked, complete>>
Clean == /\ phase = "synced" /\ phase' = "readback" /\ stage' = FALSE
         /\ UNCHANGED <<authenticated, index, visible, linked, checked, complete>>
Readback == /\ phase = "readback" /\ checked' = checked \cup {index}
            /\ IF index = Last \/ (Mutant = 2 /\ Pins /\ index = 4)
               THEN /\ complete' = TRUE /\ phase' = "done" /\ UNCHANGED index
               ELSE /\ complete' = FALSE /\ phase' = "ready" /\ index' = index + 1
            /\ UNCHANGED <<authenticated, stage, visible, linked>>
Stop == /\ phase \notin {"done", "stopped"} /\ phase' = "stopped"
        /\ UNCHANGED <<authenticated, index, stage, visible, linked, checked, complete>>
CleanOrphan == /\ phase = "stopped" /\ stage /\ stage' = FALSE
               /\ visible' = IF Mutant = 3 THEN visible \ {index} ELSE visible
               /\ UNCHANGED <<phase, authenticated, index, linked, checked, complete>>
Next == Authenticate \/ BeginStage \/ Link \/ Sync \/ Clean \/ Readback \/ Stop \/ CleanOrphan
Spec == Init /\ [][Next]_vars
Safe == /\ (stage \/ visible # {} => authenticated)
        /\ visible = linked /\ checked \subseteq visible /\ visible \subseteq Files
        /\ (complete => checked = Files /\ ~stage)
        /\ (Pins /\ 5 \in visible => 4 \in checked)
=============================================================================
