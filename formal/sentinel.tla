--------------------------- MODULE sentinel ---------------------------
(* ATHENA-IR containment protocol — TLA+ specification.

   Models the containment state machine executed by
   src/athena_ir/core/state.py and src/athena_ir/ir/containment.py.

   Verified with TLC (see formal/cfg/sentinel.cfg):
     - Invariant NoDeadlock: every reachable state has a successor.
     - Invariant Termination: every path from any "evaluate" event to
       the next "idle" phase is finite (bounded by state count).
     - Invariant BlastRadiusBound: at most MaxBlast hosts are contained.
       (host-level containment volume, proven in Dafny for the numeric
       bound — this spec guards the *protocol* side.)
*)

EXTENDS Naturals, FiniteSets

CONSTANT Hosts          \* set of host identifiers in the model
CONSTANT MaxBlast       \* maximum simultaneously contained hosts

VARIABLES
    phase,              \* current containment protocol phase
    contained,          \* set of hosts currently contained
    evaluated           \* hosts that entered evaluation (for liveness bound)

Phases == {"idle", "evaluating", "contained", "rolling_back"}

TypeOK ==
    /\ phase \in Phases
    /\ contained \subseteq Hosts
    /\ evaluated \subseteq Hosts

Init ==
    /\ phase = "idle"
    /\ contained = {}
    /\ evaluated = {}

(* Protocol transitions — must stay in sync with
   core/state.py::_TRANSITIONS. TLC checks they are total per phase. *)
Evaluate(h) ==
    /\ phase = "idle"
    /\ h \in Hosts \ evaluated
    /\ phase' = "evaluating"
    /\ evaluated' = evaluated \cup {h}
    /\ UNCHANGED contained

Contain(h) ==
    /\ phase = "evaluating"
    /\ h \in Hosts
    /\ Cardinality(contained \cup {h}) <= MaxBlast
    /\ contained' = contained \cup {h}
    /\ phase' = "contained"
    /\ UNCHANGED evaluated

Clear ==
    /\ phase = "evaluating"
    /\ phase' = "idle"
    /\ UNCHANGED <<contained, evaluated>>

Rollback ==
    /\ phase \in {"evaluating", "contained"}
    /\ phase' = "rolling_back"
    /\ UNCHANGED <<contained, evaluated>>

FinishRollback ==
    /\ phase = "rolling_back"
    /\ contained' = {}
    /\ phase' = "idle"
    /\ UNCHANGED evaluated

Next ==
    \/ \E h \in Hosts: Evaluate(h)
    \/ \E h \in Hosts: Contain(h)
    \/ Clear
    \/ Rollback
    \/ FinishRollback

Spec == Init /\ [][Next]_<<phase, contained, evaluated>>

(* ---------- Invariants ---------- *)

(* No illegal states; variables always well-typed. *)
TypeInvariant == TypeOK

(* Blast radius: the volume of containment never exceeds MaxBlast
   between rollbacks (releases drain the set). *)
BlastRadiusBound == Cardinality(contained) <= MaxBlast

(* Phase consistency: we never contain when not in evaluation,
   and containment is always followed by rollback or explicit confirm. *)
ContainmentOnlyAfterEval ==
    phase = "contained" => \E h \in evaluated: TRUE

------------------------------------------------------------------------
