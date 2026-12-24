--------------------------- MODULE BackingRelease ---------------------------
(***************************************************************************)
(* Charged backings across protocol acceptance, retransmission, peer      *)
(* acknowledgement, and kernel release (networking.md, "Backing and        *)
(* Completion Ownership", "Resource and Progress Bounds", and "Datagram    *)
(* Form"). The driver side is the terminal-release contract of rsasync    *)
(* (its model R000); this model owns no driver.                           *)
(*                                                                         *)
(* A writer gives its region, Slices slices in stream order, to the       *)
(* protocol. The layout puts each slice in a backing: for example, all in *)
(* one backing, or a frame header in one backing and its payload in       *)
(* another. The protocol accepts a prefix, and the writer keeps the       *)
(* suffix at a stable offset. The retransmit store keeps each accepted    *)
(* slice until the peer acknowledges it or the stream ends. The protocol  *)
(* sends each slice in up to Copies datagrams, each with a new packet     *)
(* number, as zero-copy sends. One datagram is one output, and it can     *)
(* gather stored slices of different backings. The driver keeps each      *)
(* accepted output until its terminal event: the send result, or the     *)
(* notice that follows a result with a notice armed.                      *)
(*                                                                         *)
(* Path "stream" checks the output of a TCP stream instead (networking.md, *)
(* "TCP sends on rsasync" and "Attached Channels"). An ordered driver      *)
(* admits consecutive outputs to its queue, and it owns each slice from    *)
(* the admission. It has one send in the kernel at a time. A send gathers  *)
(* the first slices that wait, the kernel takes a prefix of them, and the  *)
(* rest waits for the next send. Each send can have its own notice, so one *)
(* region can wait for several notices. The protocol reads the count of    *)
(* the taken bytes after the kernel use started, and the count changes no  *)
(* view. The path has no retransmit store.                                 *)
(*                                                                         *)
(* Each holder keeps its own view of each backing that it uses. The       *)
(* release hook of a backing runs in the step that drops its last view.   *)
(* The properties compare the views of each backing with the obligations  *)
(* that the design names: the suffix that the writer still owns, the      *)
(* store's unacknowledged slices, and each kernel use.                    *)
(*                                                                         *)
(* Bug selects one known-bad variant. "none" is the design.                *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    Slices,  \* The slices of the writer's region, in stream order.
    Copies,  \* The datagrams that can carry one slice: the first one and each retransmission.
    Path,    \* "datagram", or "stream": the output of a TCP stream to an ordered driver.
    Bug      \* "none", or the known-bad variant.

Bugs == {"none", "ReleaseAtAck", "WholeRelease", "DeadlineRelease",
         "ChargePerCopy", "RefusalLeak", "UnknownAck", "DoubleRelease",
         "GatherOneView", "SpanRelease", "AdmitBorrows", "AdmitRetains",
         "FirstNotice"}

ASSUME
    /\ Slices \in Nat \ {0}
    /\ Copies \in Nat \ {0}
    /\ Path \in {"datagram", "stream"}
    /\ Bug \in Bugs

S == 1 .. Slices
C == 1 .. Copies
B == S  \* The names of the backings: a layout has at most one backing for each slice.
Ends == {"cancel", "deadline", "close"}
Events == {"init", "accept", "drop", "send", "retry", "refuse", "result",
           "notice", "ack", "repeat", "unknown", "end", "admit", "cut"}

Max(X) == CHOOSE m \in X : \A x \in X : x <= m
Min(X) == CHOOSE m \in X : \A x \in X : m <= x

\* Each layout of the slices in backings, one for each renaming of the
\* backings: slice 1 is in backing 1, and each later slice is in a backing of
\* an earlier slice or in the next new one. No action or property reads the
\* name of a backing, so a renamed layout adds no behavior.
Layouts == {f \in [S -> B] :
              \A s \in S : f[s] <= 1 + Max({0} \cup {f[t] : t \in 1 .. s - 1})}

VARIABLES
    of,      \* of[s]: the backing of slice s. It does not change.
    wr,      \* The stable offset: the first slice that the protocol has not accepted.
    ad,      \* On the stream path, the first slice that the driver has not admitted.
    wgone,   \* The writer dropped its unaccepted suffix.
    st,      \* st[s]: "wait" (not accepted), "store" (accepted, not acknowledged),
             \* "acked" (the peer acknowledged it), or "dropped" (the stream ended first).
    k,       \* k[s][c]: copy c of slice s at the driver. "none": not submitted.
             \* "ref": refused, so the protocol submits it again. "queue": on the
             \* stream path, admitted, and it waits for a send. "fly": accepted,
             \* the result is pending. "zc": the result came, and its notice follows.
             \* "res": the result was terminal. "ntc": the notice came. "cut": on
             \* the stream path, a close dropped it before a send took it.
    fl,      \* The outputs in the kernel, each one the set of copies <<s, c>> that it gathers.
    end,     \* "none", or the end of the stream.
    wv,      \* The backings of which the writer holds a view.
    sv,      \* The slices of which the retransmit store holds a view.
    qv,      \* On the stream path, the slices of which the ordered driver holds a view.
    dv,      \* The driver's views on the datagram path: <<o, b>> for output o and backing b.
    xv,      \* xv[b]: the views of backing b that no holder owns: leaked views.
    rel,     \* rel[b]: how many times the release hook of backing b ran.
    charge,  \* charge[b]: how many charges of backing b the budget holds.
    ev       \* The kind of the last step. No action reads it.

vars == <<of, wr, ad, wgone, st, k, fl, end, wv, sv, qv, dv, xv, rel, charge, ev>>

\* Everything except the history variable ev.
Own == <<of, wr, ad, wgone, st, k, fl, end, wv, sv, qv, dv, xv, rel, charge>>

\* The backings that the layout uses.
Used == {of[s] : s \in S}

\* The backings of the slices a .. e.
BackingsIn(a, e) == {of[s] : s \in a .. e}

\* The backings that output o gathers.
Out(o) == {of[p[1]] : p \in o}

Views(b) ==
    (IF b \in wv THEN 1 ELSE 0)
    + Cardinality({s \in sv : of[s] = b})
    + Cardinality({s \in qv : of[s] = b})
    + Cardinality({v \in dv : v[2] = b})
    + xv[b]

InKernel(s, c) == k[s][c] \in {"fly", "zc"}

\* On the stream path, one send of the ordered driver is in the kernel.
Sending == \E s \in S : k[s][1] = "fly"

\* The first slice that the writer still owns: the first one that the protocol
\* has not accepted, or on the stream path, that the driver has not admitted.
Kept == IF Path = "stream" THEN ad ELSE wr

\* An obligation that the design names keeps backing b: the suffix in b that
\* the writer still owns, a slice of b that the store must send again, a slice
\* of b in the queue of the ordered driver, or a kernel use of a slice of b.
Held(b) ==
    \/ ~wgone /\ b \in BackingsIn(Kept, Slices)
    \/ \E s \in S : of[s] = b /\ (st[s] = "store" \/ k[s][1] = "queue")
    \/ \E s \in S, c \in C : of[s] = b /\ InKernel(s, c)

Zero == [b \in B |-> 0]

\* The release hook of each backing runs in the step that drops its last
\* view. A bug runs it extra[b] more times, or charges backing b again with
\* charged[b]. Each action ends with it, after every other update.
Settle(extra, charged) ==
    LET hook == [b \in B |-> (IF Views(b) > 0 /\ (Views(b))' = 0 THEN 1 ELSE 0) + extra[b]]
    IN /\ rel' = [b \in B |-> rel[b] + hook[b]]
       /\ charge' = [b \in B |-> charge[b] + charged[b] - hook[b]]

-----------------------------------------------------------------------------

Init ==
    /\ of \in Layouts
    /\ wr = 1
    /\ ad = 1
    /\ wgone = FALSE
    /\ st = [s \in S |-> "wait"]
    /\ k = [s \in S |-> [c \in C |-> "none"]]
    /\ fl = {}
    /\ end = "none"
    /\ wv = Used
    /\ sv = {}
    /\ qv = {}
    /\ dv = {}
    /\ xv = Zero
    /\ rel = Zero
    /\ charge = [b \in B |-> IF b \in Used THEN 1 ELSE 0]
    /\ ev = "init"

\* The last slice of the run of one backing that starts at the stable offset:
\* the end of the first region of the writer's output. Only SpanRelease reads it.
FrontEnd ==
    CHOOSE e \in wr .. Slices :
        /\ \A t \in wr .. e : of[t] = of[wr]
        /\ e = Slices \/ of[e + 1] # of[wr]

\* The protocol accepts the slices wr .. j of the writer's region. Each
\* accepted slice gets a view in the store. The writer keeps a view of each
\* backing of the suffix at the new stable offset, with no copy.
\* WholeRelease: a partial acceptance drops each view of the writer.
\* SpanRelease: a partial acceptance that covers the first region drops each
\* view of the writer, also the view of the next backing.
Accept(j) ==
    /\ Path = "datagram"
    /\ end = "none"
    /\ ~wgone
    /\ wr <= j
    /\ UNCHANGED <<of, ad, wgone, k, fl, end, qv, dv, xv>>
    /\ wr' = j + 1
    /\ st' = [s \in S |-> IF s \in wr .. j THEN "store" ELSE st[s]]
    /\ sv' = sv \cup (wr .. j)
    /\ wv' = CASE j < Slices /\ Bug = "WholeRelease" -> {}
               [] j < Slices /\ Bug = "SpanRelease" /\ FrontEnd <= j -> {}
               [] OTHER -> BackingsIn(j + 1, Slices)
    /\ ev' = "accept"
    /\ Settle(Zero, Zero)

\* The writer drops its unaccepted suffix: a cancelled write, or a caller
\* that keeps no use for it after the stream ended.
WriterDrop ==
    /\ ~wgone
    /\ wr <= Slices
    /\ UNCHANGED <<of, wr, ad, st, k, fl, end, sv, qv, dv, xv>>
    /\ wgone' = TRUE
    /\ wv' = {}
    /\ ev' = "drop"
    /\ Settle(Zero, Zero)

\* The next copy of slice s: the first copy that the driver did not accept.
\* A retransmission comes after the protocol declared the copy before it
\* lost, which can be a spurious loss, so that copy was submitted.
NextCopy(s) ==
    CHOOSE c \in C : k[s][c] \in {"none", "ref"} /\ (c = 1 \/ k[s][c - 1] \notin {"none", "ref"})

Sendable(s) == st[s] = "store" /\ \E c \in C : k[s][c] \in {"none", "ref"}

\* The protocol sends one datagram that gathers the next copy of each slice
\* in G, with a new packet number. The driver accepts the output and keeps a
\* view of each backing that it gathers until its terminal event, or it
\* refuses the output. Then the binding gets its views back and drops them,
\* and the protocol submits the same copies again.
\* GatherOneView: the driver keeps a view of the backing of the first slice only.
Send(G) ==
    LET o == {<<s, NextCopy(s)>> : s \in G}
        held == IF Bug = "GatherOneView" THEN {of[Min(G)]} ELSE Out(o)
    IN /\ Path = "datagram"
       /\ end = "none"
       /\ \A s \in G : Sendable(s)
       /\ UNCHANGED <<of, wr, ad, wgone, st, end, wv, sv, qv>>
       /\ \/ /\ k' = [s \in S |-> [c \in C |-> IF <<s, c>> \in o THEN "fly" ELSE k[s][c]]]
             /\ fl' = fl \cup {o}
             /\ dv' = dv \cup {<<o, b>> : b \in held}
             /\ xv' = xv
             /\ ev' = IF \E p \in o : k[p[1]][p[2]] = "ref" THEN "retry" ELSE "send"
             /\ Settle(Zero, [b \in B |-> IF Bug = "ChargePerCopy" /\ b \in Out(o) THEN 1 ELSE 0])
          \/ /\ \E p \in o : k[p[1]][p[2]] = "none"
             /\ k' = [s \in S |-> [c \in C |-> IF <<s, c>> \in o THEN "ref" ELSE k[s][c]]]
             /\ UNCHANGED <<fl, dv>>
             /\ xv' = IF Bug = "RefusalLeak"
                      THEN [b \in B |-> IF b \in Out(o) THEN xv[b] + 1 ELSE xv[b]]
                      ELSE xv
             /\ ev' = "refuse"
             /\ Settle(Zero, Zero)

\* The send result of datagram o. With a notice armed, the driver keeps its
\* views for the notice. Without one, the result is terminal and the views drop.
Result(o) ==
    /\ Path = "datagram"
    /\ \A p \in o : k[p[1]][p[2]] = "fly"
    /\ UNCHANGED <<of, wr, ad, wgone, st, end, wv, sv, qv, xv>>
    /\ \/ /\ k' = [s \in S |-> [c \in C |-> IF <<s, c>> \in o THEN "zc" ELSE k[s][c]]]
          /\ UNCHANGED <<fl, dv>>
          /\ ev' = "result"
          /\ Settle(Zero, Zero)
       \/ /\ k' = [s \in S |-> [c \in C |-> IF <<s, c>> \in o THEN "res" ELSE k[s][c]]]
          /\ fl' = fl \ {o}
          /\ dv' = {v \in dv : v[1] # o}
          /\ ev' = "result"
          /\ Settle(Zero, [b \in B |-> IF Bug = "ChargePerCopy" /\ b \in Out(o) THEN -1 ELSE 0])

\* The zero-copy notice of output o: the kernel no longer reads its pages,
\* and the driver drops its views of o.
\* FirstNotice: the ordered driver drops each of its views of the backings of
\* o, also for a slice that waits or that another send carries.
Notice(o) ==
    /\ \A p \in o : k[p[1]][p[2]] = "zc"
    /\ UNCHANGED <<of, wr, ad, wgone, st, end, wv, sv, xv>>
    /\ k' = [s \in S |-> [c \in C |-> IF <<s, c>> \in o THEN "ntc" ELSE k[s][c]]]
    /\ fl' = fl \ {o}
    /\ qv' = {s \in qv : <<s, 1>> \notin o /\ ~(Bug = "FirstNotice" /\ of[s] \in Out(o))}
    /\ dv' = {v \in dv : v[1] # o}
    /\ ev' = "notice"
    /\ Settle(Zero, [b \in B |-> IF Bug = "ChargePerCopy" /\ b \in Out(o) THEN -1 ELSE 0])

\* An acknowledgement frame names the packet number of copy c of slice s.
\* The peer can repeat it, acknowledge another copy of a slice that it
\* acknowledged, or, when faulty, name a number that the sender never sent.
\* Only the first acknowledgement of a sent copy ends the store's retention.
\* ReleaseAtAck: it drops the driver's views of the backing of s in each
\* output that carries another copy of s.
PeerAck(s, c) ==
    LET known == k[s][c] \notin {"none", "ref"}
        first == st[s] = "store" /\ (known \/ Bug = "UnknownAck")
    IN /\ Path = "datagram"
       /\ UNCHANGED <<of, wr, ad, wgone, k, fl, end, wv, qv, xv>>
       /\ st' = IF first THEN [st EXCEPT ![s] = "acked"] ELSE st
       /\ sv' = IF first THEN sv \ {s} ELSE sv
       /\ dv' = IF first /\ Bug = "ReleaseAtAck"
                THEN {v \in dv : ~(v[2] = of[s] /\ \E d \in C \ {c} : <<s, d>> \in v[1])}
                ELSE dv
       /\ ev' = CASE ~known -> "unknown"
                  [] st[s] = "store" -> "ack"
                  [] OTHER -> "repeat"
       /\ Settle(Zero, Zero)

\* The stream ends: a cancellation, a request deadline, or a close. It stops
\* new acceptance and new sends, and the store drops each slice that it kept.
\* Each kernel use keeps its views until its own terminal event.
\* The ordered driver sends each admitted slice also after a cancellation or a
\* deadline. A close ends its queue at CloseDone.
\* DeadlineRelease: a deadline drops the driver's views.
\* DoubleRelease: the close runs the hook again for each backing that no view holds.
End(why) ==
    /\ end = "none"
    /\ UNCHANGED <<of, wr, ad, wgone, k, fl, wv, qv, xv>>
    /\ end' = why
    /\ st' = [s \in S |-> IF st[s] = "store" THEN "dropped" ELSE st[s]]
    /\ sv' = {}
    /\ dv' = IF why = "deadline" /\ Bug = "DeadlineRelease" THEN {} ELSE dv
    /\ ev' = "end"
    /\ Settle([b \in B |-> IF why = "close" /\ Bug = "DoubleRelease" /\ b \in Used /\ Views(b) = 0
                           THEN 1 ELSE 0],
              Zero)

\* The ordered driver of a stream admits the slices ad .. j to its queue. It
\* keeps a view of each of them until the terminal event of the send that takes
\* it, and the writer keeps only its views of the slices after them.
\* AdmitBorrows: the driver takes no view of its own, as if the writer kept
\* the admitted slices for it.
\* AdmitRetains: the writer keeps its views of the admitted slices until the
\* driver reports them.
Admit(j) ==
    /\ Path = "stream"
    /\ end = "none"
    /\ ~wgone
    /\ ad <= j
    /\ UNCHANGED <<of, wr, wgone, st, fl, end, sv, dv, xv>>
    /\ ad' = j + 1
    /\ k' = [s \in S |-> [c \in C |-> IF s \in ad .. j /\ c = 1 THEN "queue" ELSE k[s][c]]]
    /\ qv' = IF Bug = "AdmitBorrows" THEN qv ELSE qv \cup (ad .. j)
    /\ wv' = IF Bug = "AdmitRetains" THEN wv ELSE BackingsIn(j + 1, Slices)
    /\ ev' = "admit"
    /\ Settle(Zero, Zero)

\* The ordered driver starts its next send when none is in the kernel. The
\* send gathers the waiting slices through j, the first ones first.
Drain(j) ==
    LET o == {<<s, 1>> : s \in {i \in 1 .. j : k[i][1] = "queue"}}
    IN /\ Path = "stream"
       /\ end # "close"
       /\ ~Sending
       /\ k[j][1] = "queue"
       /\ UNCHANGED <<of, wr, ad, wgone, st, end, wv, sv, qv, dv, xv>>
       /\ k' = [s \in S |-> [c \in C |-> IF <<s, c>> \in o THEN "fly" ELSE k[s][c]]]
       /\ fl' = fl \cup {o}
       /\ ev' = "send"
       /\ Settle(Zero, Zero)

\* The result of the send of the ordered driver: the kernel took its slices
\* through j. With a notice armed, the driver keeps its views of them for the
\* notice. Without one, the result is terminal for them, and the views drop.
\* The rest of the send waits again, before each later slice.
Take(j) ==
    LET o == {<<s, 1>> : s \in {i \in S : k[i][1] = "fly"}}
        t == {p \in o : p[1] <= j}
    IN /\ Path = "stream"
       /\ k[j][1] = "fly"
       /\ UNCHANGED <<of, wr, ad, wgone, st, end, wv, sv, dv, xv>>
       /\ \E to \in {"zc", "res"} :
            /\ k' = [s \in S |-> [c \in C |->
                       CASE <<s, c>> \in t -> to
                         [] <<s, c>> \in o \ t -> "queue"
                         [] OTHER -> k[s][c]]]
            /\ fl' = (fl \ {o}) \cup (IF to = "zc" THEN {t} ELSE {})
            /\ qv' = IF to = "zc" THEN qv ELSE {s \in qv : <<s, 1>> \notin t}
       /\ ev' = "result"
       /\ Settle(Zero, Zero)

\* The close of the ordered driver ends after the result of its last send. The
\* driver then drops each slice that waits, and keeps its views for the notices.
CloseDone ==
    LET w == {s \in S : k[s][1] = "queue"}
    IN /\ Path = "stream"
       /\ end = "close"
       /\ ~Sending
       /\ w # {}
       /\ UNCHANGED <<of, wr, ad, wgone, st, fl, end, wv, sv, dv, xv>>
       /\ k' = [s \in S |-> [c \in C |-> IF s \in w /\ c = 1 THEN "cut" ELSE k[s][c]]]
       /\ qv' = qv \ w
       /\ ev' = "cut"
       /\ Settle(Zero, Zero)

\* The protocol reads the count of the driver: the kernel took each slice
\* through j. The count can end inside an admitted output. It changes no view,
\* because the driver owns the slices. A repeated or older count changes
\* nothing, and a count past the admitted slices refuses and changes nothing.
AcceptThrough(j) ==
    /\ Path = "stream"
    /\ j \in wr .. ad - 1 => k[j][1] \in {"zc", "res", "ntc"}
    /\ UNCHANGED <<of, ad, wgone, st, k, fl, end, sv, qv, dv, xv>>
    /\ IF wr <= j /\ j < ad
       THEN /\ wr' = j + 1
            /\ wv' = IF Bug = "AdmitRetains" THEN wv \cap BackingsIn(j + 1, Slices) ELSE wv
            /\ ev' = "accept"
       ELSE /\ UNCHANGED <<wr, wv>>
            /\ ev' = IF j < wr THEN "repeat" ELSE "unknown"
    /\ Settle(Zero, Zero)

Next ==
    \/ \E j \in S : Accept(j)
    \/ \E j \in S : Admit(j) \/ Drain(j) \/ Take(j)
    \/ \E j \in 0 .. Slices : AcceptThrough(j)
    \/ CloseDone
    \/ WriterDrop
    \/ \E G \in (SUBSET S) \ {{}} : Send(G)
    \/ \E o \in fl : Result(o) \/ Notice(o)
    \/ \E s \in S, c \in C : PeerAck(s, c)
    \/ \E why \in Ends : End(why)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Properties *)

TypeOK ==
    /\ of \in Layouts
    /\ wr \in 1 .. Slices + 1
    /\ ad \in 1 .. Slices + 1
    /\ wgone \in BOOLEAN
    /\ st \in [S -> {"wait", "store", "acked", "dropped"}]
    /\ k \in [S -> [C -> {"none", "ref", "queue", "fly", "zc", "res", "ntc", "cut"}]]
    /\ fl \subseteq SUBSET (S \X C)
    /\ end \in {"none"} \cup Ends
    /\ wv \subseteq B
    /\ sv \subseteq S
    /\ qv \subseteq S
    /\ dv \subseteq fl \X B
    /\ xv \in [B -> Nat]
    /\ rel \in [B -> Nat]
    /\ charge \in [B -> Int]
    /\ ev \in Events

\* Each retained reference and each kernel use keeps its backing alive.
AliveWhileHeld == \A b \in Used : Held(b) => rel[b] = 0

\* The budget counts each backing once while it is alive, and not after its
\* release.
ChargedOnce == \A b \in Used : charge[b] = IF rel[b] = 0 THEN 1 ELSE 0

\* The release of each backing runs at most once.
ReleaseAtMostOnce == \A b \in Used : rel[b] <= 1

\* The release of a backing has run when no obligation of it remains, so it
\* runs in the step that ends its last obligation.
ReleasedAfterLast == \A b \in Used : ~Held(b) => rel[b] = 1

\* After a partial acceptance or admission, the writer keeps a view of each
\* backing of the suffix that it still owns, until the writer drops it.
SuffixKept == \A b \in Used : (~wgone /\ b \in BackingsIn(Kept, Slices)) => b \in wv

\* A repeated acknowledgement and an acknowledgement of a number that the
\* sender never sent change no ownership.
AckKeepsOwnership == [][ev' \in {"repeat", "unknown"} => UNCHANGED Own]_vars

-----------------------------------------------------------------------------
(* Reachability targets. Each witness profile names one Not<Target>       *)
(* property, and its violation shows a trace to the target.               *)

\* The last step was the first acknowledgement of slice s, and no other
\* slice is acknowledged, so the step acknowledged s.
AckedNow(s) == ev = "ack" /\ st[s] = "acked" /\ \A t \in S \ {s} : st[t] # "acked"

\* The four orders of the acknowledgement and the notices of two copies.
NotAckBeforeNotices == ~\E s \in S : AckedNow(s) /\ k[s][1] = "zc" /\ k[s][2] = "zc"
NotAckAfterFirstNotice == ~\E s \in S : AckedNow(s) /\ k[s][1] = "ntc" /\ k[s][2] = "zc"
NotAckAfterRetransmitNotice == ~\E s \in S : AckedNow(s) /\ k[s][1] = "zc" /\ k[s][2] = "ntc"
NotAckAfterNotices == ~\E s \in S : AckedNow(s) /\ k[s][1] = "ntc" /\ k[s][2] = "ntc"

\* A stream end with a kernel use: no submission follows an end, so a notice
\* that releases the last backing after an end was pending at the end.
NotEndedThenNotice(why) == ~(end = why /\ ev = "notice" /\ \A b \in Used : rel[b] = 1)
NotCancelThenNotice == NotEndedThenNotice("cancel")
NotDeadlineThenNotice == NotEndedThenNotice("deadline")
NotCloseThenNotice == NotEndedThenNotice("close")

\* A refused copy is submitted again and accepted.
NotRefusedRetry == ev # "retry"

\* A backing is released while a refused copy of one of its slices was never sent.
NotRefusedRelease == ~\E s \in S, c \in C : rel[of[s]] = 1 /\ k[s][c] = "ref"

\* The protocol accepts the last slice after the peer acknowledged the first.
NotSuffixLater == ~(ev = "accept" /\ wr = Slices + 1 /\ st[1] = "acked")

\* An output that gathers two backings waits for its notice, and no other
\* holder keeps either backing: the store keeps none of its slices, and the
\* writer has no suffix.
NotGatherWait ==
    ~\E o \in fl :
        /\ Cardinality(Out(o)) >= 2
        /\ \A p \in o : k[p[1]][p[2]] = "zc" /\ st[p[1]] # "store"
        /\ wv = {}

\* One backing is released while the writer still holds another: a partial
\* acceptance ended at the end of the first backing, and the backings release
\* apart.
NotSplitRelease == ~\E b, d \in Used : b # d /\ rel[b] = 1 /\ d \in wv

\* On the stream path, the protocol accepts a prefix that ends inside an
\* output, and the driver still holds the rest of that output.
NotAcceptInsideOutput ==
    ~(ev = "accept" /\ \E s, t \in S : s < wr /\ wr <= t /\ of[s] = of[t] /\ t \in qv)

\* The parts that two sends took from one backing wait for their own notices.
NotTwoNotices ==
    ~\E o, q \in fl :
        /\ o # q
        /\ Out(o) \cap Out(q) # {}
        /\ \A p \in o \cup q : k[p[1]][p[2]] = "zc"

\* One send of the ordered driver gathers two backings and waits for its notice.
NotStreamGather ==
    ~\E o \in fl : Cardinality(Out(o)) >= 2 /\ \A p \in o : k[p[1]][p[2]] = "zc"

\* A notice releases a backing before the protocol reads the count of its bytes.
NotNoticeBeforeAccept ==
    ~(ev = "notice" /\ \E s \in S : wr <= s /\ k[s][1] = "ntc" /\ rel[of[s]] = 1)

\* A close drops the rest of a backing, and the notice of the part that went
\* releases it.
NotCloseCut ==
    ~(end = "close" /\ ev = "notice"
      /\ \E s, t \in S : of[s] = of[t] /\ k[s][1] = "ntc" /\ k[t][1] = "cut" /\ rel[of[s]] = 1)

=============================================================================
