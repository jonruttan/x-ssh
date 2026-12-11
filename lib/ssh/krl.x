; # x-ssh -- SSH on x-lang
;
; ## lib/ssh/krl.x -- key revocation lists
;
; @author [Jon Ruttan](jonruttan@gmail.com)
; @copyright 2026 Jon Ruttan
; @license MIT No Attribution (MIT-0)
;
; OpenSSH's key revocation list (PROTOCOL.krl): a header -- the magic
; "SSHKRL\n\0", format 1, the list's version, the time it was made,
; flags, a reserved string and a comment -- then sections: certificates
; revoked by serial or key id under one CA or any; plain keys revoked
; whole, or by the SHA1 or SHA256 hash of their blob.  Read as krl.c's
; ssh_krl_from_blob reads one, a key checked as its ssh_krl_check_key
; checks it, and written as its ssh_krl_to_blob writes one: each CA's
; serials in whichever of list, range and bitmap sections its cost model
; finds smallest.

(module ssh/krl)

(import x/type/vector)
(import x/sys/file)
(import x/codec/hex)
(import x/codec/sha1)
(import x/codec/sha256)
(import ssh/bytes ssh-out ssh-put-byte ssh-put-uint32 ssh-put-uint64 ssh-put-bytes ssh-put-string ssh-put-text ssh-put-mpint ssh-out-run
  ssh-in ssh-in-left ssh-get-byte ssh-get-uint32 ssh-get-string ssh-get-text ssh-copy)
(import ssh/pubkey ssh-pubkey-blob ssh-pubkey-cert? ssh-pubkey-cert ssh-pubkey-plain)

(import x/core/doors str-byte-ref char->int str-make obj-ref obj-set!)

(def %byte (fn (_ s i) (char->int (str-byte-ref s i))))
(def %num (fn (_ n) ((prim-ref (lit convert) (lit to)) n (Type named STRING) 10)))
(def %after (fn (_ n s) (Str8 sub n (- (Str8 length s) n) s)))

; A KRL: (VERSION DATE COMMENT CERTS KEYS SHA1S SHA256S).  CERTS are
; (CA SERIALS IDS), in the order their CAs came: CA a CA key's blob in
; hex, "" for any CA; SERIALS the serials revoked, as (LO . HI) ranges
; apart and in order; IDS the key ids revoked, in order.  KEYS are plain
; keys' blobs and SHA1S and SHA256S hashes of them, in hex, each list in
; krl.c's order: shorter first, then by their bytes.
(def ssh-krl-new (fn (_) (list 0 0 "" () () () ())))

(def %set (fn (_ l k v) (List map (fn (_ i) (if (= i k) v (List ref i l))) (List range 0 (List length l)))))

; Serials are uint64s, held in x-lang's wrapping integer: compared
; unsigned.
(def %u< (fn (_ a b) (if (< a 0) (if (< b 0) (< a b) #f) (if (< b 0) #t (< a b)))))

(def %hex
  (fn (_ buf start len)
    (Hex encode-bytes ((fn (self i acc) (if (< i 0) acc (self (- i 1) (pair (%byte buf (+ start i)) acc)))) (- len 1) ()))))

; Hex as bytes: (BUF . LEN).
(def ssh-krl-unhex
  (fn (_ h)
    (def out (ssh-out))
    (List for-each (fn (_ b) (ssh-put-byte out b)) (Hex decode-bytes h))
    (ssh-out-run out)))

; A key's plain blob, and the SHA1 and SHA256 hashes of it, in hex: a
; certificate's are its key's.
(def %plain (fn (_ key) (ssh-pubkey-blob (ssh-pubkey-plain key))))
(def ssh-krl-hex (fn (_ key) ((fn (_ r) (%hex (first r) (List ref 1 r) (List ref 2 r))) (%plain key))))
(def ssh-krl-sha1
  (fn (_ key) ((fn (_ r) (Sha1 hex-n (ssh-copy (first r) (List ref 1 r) (List ref 2 r)) (List ref 2 r))) (%plain key))))
(def ssh-krl-sha256
  (fn (_ key) ((fn (_ r) (Sha256 hex-n (ssh-copy (first r) (List ref 1 r) (List ref 2 r)) (List ref 2 r))) (%plain key))))

(def %blob<?
  (fn (_ a b) (if (= (Str8 length a) (Str8 length b)) (Str8 <? a b) (< (Str8 length a) (Str8 length b)))))

(def %insert
  (fn (_ less? xs x) (if (List any? (fn (_ y) (str=? x y)) xs) xs (List sort less? (pair x xs)))))

; Ranges with LO..HI added: in order, those that meet or touch made one.
(def %add-range
  (fn (_ rs lo hi)
    (List reverse
      (List fold
        (fn (_ acc r)
          (if (null? acc) (list r)
            ((fn (_ p)
               (if (if (= (rest p) -1) #t (not (%u< (+ (rest p) 1) (first r))))
                 (pair (pair (first p) (if (%u< (rest p) (rest r)) (rest r) (rest p))) (rest acc))
                 (pair r acc)))
             (first acc))))
        () (List sort (fn (_ a b) (%u< (first a) (first b))) (pair (pair lo hi) rs))))))

; The KRL with a CA's (SERIALS IDS) changed by f, its section made after
; the others when there is none.
(def %with-ca
  (fn (_ krl ca f)
    (def certs (List ref 3 krl))
    (def all (if (List any? (fn (_ c) (str=? (first c) ca)) certs) certs (List append certs (list (list ca () ())))))
    (%set krl 3 (List map (fn (_ c) (if (str=? (first c) ca) (pair ca (f (rest c))) c)) all))))

(def ssh-krl-revoke-serials
  (fn (_ krl ca lo hi) (%with-ca krl ca (fn (_ s) (list (%add-range (first s) lo hi) (List ref 1 s))))))

(def ssh-krl-revoke-id
  (fn (_ krl ca id) (%with-ca krl ca (fn (_ s) (list (first s) (%insert (fn (_ a b) (Str8 <? a b)) (List ref 1 s) id))))))

; A blob or hash, in hex, added to KEYS (4), SHA1S (5) or SHA256S (6).
(def ssh-krl-revoke-hash
  (fn (_ krl which h) (%set krl which (%insert %blob<? (List ref which krl) h))))

; A key revoked as ssh-keygen -k revokes a key it is given: a plain key
; whole; a certificate by its serial under its CA, or by its key id when
; its serial is 0.
(def ssh-krl-revoke-key
  (fn (_ krl key)
    (if (not (ssh-pubkey-cert? key)) (ssh-krl-revoke-hash krl 4 (ssh-krl-hex key))
      (do (def c (ssh-pubkey-cert key))
          (def ca (ssh-krl-hex (List ref 8 c)))
          (if (= (first c) 0) (ssh-krl-revoke-id krl ca (List ref 2 c))
            (ssh-krl-revoke-serials krl ca (first c) (first c)))))))

; --- checking ----------------------------------------------------------

; Whether the KRL revokes a key: its hashes or its plain blob listed, or
; for a certificate its key id or serial -- 0 is none -- under its CA or
; any; then a certificate's CA, the same way.
(def %key-revoked?
  (fn (_ krl key)
    (def in? (fn (_ k h) (List any? (fn (_ x) (str=? x h)) (List ref k krl))))
    (if (if (in? 5 (ssh-krl-sha1 key)) #t (if (in? 6 (ssh-krl-sha256 key)) #t (in? 4 (ssh-krl-hex key)))) #t
      (if (not (ssh-pubkey-cert? key)) #f
        (do (def c (ssh-pubkey-cert key))
            (def ca (ssh-krl-hex (List ref 8 c)))
            (def serial (first c))
            (def id (List ref 2 c))
            (List any?
              (fn (_ sect)
                (if (if (str=? (first sect) ca) #t (str=? (first sect) ""))
                  (if (List any? (fn (_ i) (str=? i id)) (List ref 2 sect)) #t
                    (if (= serial 0) #f
                      (List any? (fn (_ s) (if (%u< serial (first s)) #f (not (%u< (rest s) serial)))) (List ref 1 sect))))
                  #f))
              (List ref 3 krl)))))))

(def ssh-krl-revokes?
  (fn (_ krl key)
    (if (%key-revoked? krl key) #t
      (if (ssh-pubkey-cert? key) (%key-revoked? krl (List ref 8 (ssh-pubkey-cert key))) #f))))

; --- reading -----------------------------------------------------------

(def %magic (list 83 83 72 75 82 76 10 0))

; Whether bytes begin as a KRL does.
(def ssh-krl?
  (fn (_ buf len)
    (if (< len 8) #f (List all? (fn (_ i) (= (%byte buf i) (List ref i %magic))) (List range 0 8)))))

; A refusal: the reason, in OpenSSH's words, and the line krl.c logs of
; it, when it logs one.
(def %bad (fn (_ why . log) (Err raise 'value (Str8 append "krl: " why (if (null? log) "" (Str8 append "\t" (first log)))) ())))

(def %u64 (fn (_ in) ((fn (_ hi) (| (<< hi 32) (ssh-get-uint32 in))) (ssh-get-uint32 in))))

(def %revoke-range
  (fn (_ krl ca lo hi)
    (if (if (= lo 0) #t (%u< hi lo)) (%bad "invalid argument") (ssh-krl-revoke-serials krl ca lo hi))))

; An extension: its name, whether it is critical, its contents.  None is
; understood, so a critical one refuses the KRL.
(def %extension
  (fn (_ in)
    (def bad (fn (_) (%bad "invalid format" "KRL has invalid extension section")))
    (def name (guard (e (bad)) (ssh-get-text in)))
    (def crit (guard (e (bad)) (ssh-get-byte in)))
    (guard (e (bad)) (ssh-get-string in))
    (unless (= (ssh-in-left in) 0) (%bad "invalid format" "KRL has invalid extension section: trailing data"))
    (unless (= crit 0)
      (%bad "requested feature not supported" (Str8 append "KRL contains unsupported critical section \"" name "\"")))))

; A bitmap section: a first serial, and an mpint whose bit N revokes the
; serial N past it.
(def %bitmap
  (fn (_ in buf krl ca)
    (def lo (%u64 in))
    (def r (ssh-get-string in))
    (def n (rest r))
    (when (if (> n 0) (>= (%byte buf (first r)) 128) #f) (%bad "bignum is negative"))
    (when (> n 2049) (%bad "bignum is too large"))
    (def bit? (fn (_ k) (= 1 (& 1 (>> (%byte buf (+ (first r) (- n 1 (>> k 3)))) (& k 7))))))
    ; the runs of set bits, low first, as (FROM . TO)
    (def runs
      ((fn (self k from acc)
         (match
           ((= k (* 8 n)) (List reverse (if (null? from) acc (pair (pair from (- k 1)) acc))))
           ((bit? k) (self (+ k 1) (if (null? from) k from) acc))
           ((null? from) (self (+ k 1) () acc))
           (#t (self (+ k 1) () (pair (pair from (- k 1)) acc)))))
       0 () ()))
    (List fold (fn (_ k run) (%revoke-range k ca (+ lo (first run)) (+ lo (rest run)))) krl runs)))

; A certificates section: the CA's blob, or none for any CA, a reserved
; string, then subsections of serials listed, a range, a bitmap, or key
; ids.
(def %certs
  (fn (_ in buf krl)
    (def car (ssh-get-string in))
    (ssh-get-string in)
    (def ca (%hex buf (first car) (rest car)))
    ((fn (self krl)
       (if (= (ssh-in-left in) 0) krl
         (do (def type (ssh-get-byte in))
             (def r (ssh-get-string in))
             (def sub (ssh-in buf (first r) (rest r)))
             (def next
               (match
                 ((= type 32)
                   ((fn (each k) (if (= (ssh-in-left sub) 0) k (each ((fn (_ s) (%revoke-range k ca s s)) (%u64 sub))))) krl))
                 ((= type 33) ((fn (_ lo) (%revoke-range krl ca lo (%u64 sub))) (%u64 sub)))
                 ((= type 34) (%bitmap sub buf krl ca))
                 ((= type 35) ((fn (each k) (if (= (ssh-in-left sub) 0) k (each (ssh-krl-revoke-id k ca (ssh-get-text sub))))) krl))
                 ((= type 57) (do (%extension sub) krl))
                 (#t (%bad "invalid format" (Str8 append "Unsupported KRL certificate section " (%num type))))))
             (unless (= (ssh-in-left sub) 0) (%bad "invalid format" "KRL certificate section contains unparsed data"))
             (self next))))
     krl)))

; A section of blobs or hashes, each want bytes long when want is not 0.
(def %blobs
  (fn (_ in buf krl which want)
    ((fn (self krl)
       (if (= (ssh-in-left in) 0) krl
         ((fn (_ r)
            (when (if (> want 0) (not (= (rest r) want)) #f) (%bad "invalid format" "blob_section: bad length"))
            (self (ssh-krl-revoke-hash krl which (%hex buf (first r) (rest r)))))
          (ssh-get-string in))))
     krl)))

(def %read
  (fn (_ buf len)
    (def in (ssh-in buf 8 (- len 8)))
    ((fn (_ v) (unless (= v 1) (%bad "invalid format" (Str8 append "ssh_krl_from_blob: unsupported KRL format version " (%num v))))) (ssh-get-uint32 in))
    (def header
      (guard (e (%bad "incomplete message" "ssh_krl_from_blob: parse KRL header: incomplete message"))
        (def version (%u64 in))
        (def date (%u64 in))
        (%u64 in)
        (ssh-get-string in)
        (list version date (ssh-get-text in))))
    ((fn (self krl)
       (if (= (ssh-in-left in) 0) krl
         (do (def type (ssh-get-byte in))
             (def r (ssh-get-string in))
             (def sect (ssh-in buf (first r) (rest r)))
             (def next
               (match
                 ((= type 1) (%certs sect buf krl))
                 ((= type 2) (%blobs sect buf krl 4 0))
                 ((= type 3) (%blobs sect buf krl 5 20))
                 ((= type 5) (%blobs sect buf krl 6 32))
                 ((= type 255) (do (%extension sect) krl))
                 ; a signature: its key, read above, then the signature
                 ((= type 4) (do (ssh-get-string in) krl))
                 (#t (%bad "invalid format" (Str8 append "Unsupported KRL section " (%num type))))))
             (unless (if (= type 4) #t (= (ssh-in-left sect) 0)) (%bad "invalid format" "KRL section contains unparsed data"))
             (self next))))
     (List append header (list () () () ())))))

; A KRL's bytes read: the KRL, or (REASON LOG) when they do not read --
; the reason in OpenSSH's words, and the line krl.c logs of it, or ().
(def %attempt
  (fn (_ buf len)
    (if (not (ssh-krl? buf len)) (list "KRL file has invalid magic number" ())
      (guard (e ((fn (_ t)
                   (if (if (> (Str8 length t) 5) (str=? (Str8 sub 0 5 t) "krl: ") #f)
                     ((fn (_ body tab) (if (null? tab) (list body ()) (list (Str8 sub 0 tab body) (%after (+ tab 1) body))))
                      (%after 5 t) (Str8 index-of "\t" (%after 5 t)))
                     (list "incomplete message" ())))
                 (Err text e)))
        (%read buf len)))))

(def %failed? (fn (_ r) (str? (first r))))

; A KRL's bytes read: the KRL, or the reason they do not read, a string
; in OpenSSH's words.
(def ssh-krl-read (fn (_ buf len) ((fn (_ r) (if (%failed? r) (first r) r)) (%attempt buf len))))

; The line krl.c logs of bytes that do not read as a KRL, or ().
(def ssh-krl-why (fn (_ buf len) ((fn (_ r) (if (%failed? r) (List ref 1 r) ())) (%attempt buf len))))

; A file's bytes as (BUF . LEN), or the reason it does not read.
(def ssh-krl-file
  (fn (_ path)
    (def fd (guard (e -1) (File open path (lit rdonly))))
    (if (< fd 0) (if (File exists? path) "Permission denied" "No such file or directory")
      (do (def out (ssh-out))
          (def chunk (str-make 65536))
          ((fn (self) ((fn (_ n) (when (> n 0) (do (ssh-put-bytes out chunk 0 n) (self)))) (guard (e 0) (File read fd chunk 65536)))))
          (File close fd)
          (ssh-out-run out)))))

; --- writing -----------------------------------------------------------

(def %LIST 32)
(def %RANGE 33)
(def %BITMAP 34)
(def %most 9223372036854775807)

; A section: its type, then its bytes (BUF . LEN) as a string.
(def %section
  (fn (_ out type r) (ssh-put-byte out type) (ssh-put-string out (first r) 0 (rest r))))

; krl.c's choose_next_state: the section the next run of contig serials
; goes in, from the one open, the gap from the last serial and to the
; next, and the bytes of a bitmap open, by its cost in bits of each kind:
; (STATE . NEW), NEW when a bitmap is to start afresh.
(def %choose
  (fn (_ state contig final last-gap next-gap bitmap-len)
    (def cap (fn (_ v) (if (if (< v 0) #t (> v 2147483648)) 2147483648 v)))
    (def c (cap contig))
    (def ng (if final 0 ((fn (_ g) (if (< g 72) g 72)) (cap next-gap))))
    (def tail (if final 0 72))
    (def bytes (fn (_ bits) (>> (+ bits 7) 3)))
    (def cost-list (bytes (+ (if (= state %LIST) 0 8) (* 64 c) tail)))
    (def cost-range (bytes (+ 8 128 tail)))
    (def cost-bitmap ((fn (_ b) (if (>= (+ bitmap-len b) 2048) %most b))
                      (bytes (+ (if (= state %BITMAP) 0 72) (cap last-gap) c ng))))
    (def cost-restart (bytes (+ 72 c ng)))
    (def p1 (pair %BITMAP cost-bitmap))
    (def p2 (if (< cost-range (rest p1)) (pair %RANGE cost-range) p1))
    (def p3 (if (< cost-list (rest p2)) (pair %LIST cost-list) p2))
    (if (< cost-restart (rest p3)) (pair %BITMAP #t) (pair (first p3) #f))))

; A bitmap's mpint: the bit N past start set for each serial of runs.
(def %bitmap-put
  (fn (_ out start runs)
    (def top (List fold (fn (_ m r) (if (> (- (rest r) start) m) (- (rest r) start) m)) 0 runs))
    (def n (+ 1 (>> top 3)))
    (def v (Vector make n 0))
    (List for-each
      (fn (_ r)
        ((fn (each i)
           (unless (> i (- (rest r) start))
             (do (def at (- n (>> i 3)))
                 (obj-set! v at (| (obj-ref v at) (<< 1 (& i 7))))
                 (each (+ i 1)))))
         (- (first r) start)))
      runs)
    (def b (ssh-out))
    (List for-each (fn (_ i) (ssh-put-byte b (obj-ref v i))) (List range 1 (+ n 1)))
    ((fn (_ r) (ssh-put-mpint out (first r) 0 (rest r))) (ssh-out-run b))))

; A CA's serials as krl.c's revoked_certs_generate writes them.
(def %serials-put
  (fn (_ out rs)
    (def flush
      (fn (_ state sect start runs)
        (if (= state %BITMAP)
          (do (def s (ssh-out))
              (ssh-put-uint64 s start)
              (%bitmap-put s start runs)
              (%section out state (ssh-out-run s)))
          (%section out state (ssh-out-run sect)))))
    ((fn (self rs state sect start runs last)
       (if (null? rs) (unless (= state 0) (flush state sect start runs))
         (do (def lo (first (first rs)))
             (def hi (rest (first rs)))
             (def final (null? (rest rs)))
             (def ch (%choose state (+ 1 (- hi lo)) final (if (= state 0) 0 (- lo last))
                       (if final 0 (- (first (first (rest rs))) hi))
                       (if (= state %BITMAP) (+ 1 (>> (- last start) 3)) 0)))
             (def next (first ch))
             (def flushed (if (= state 0) #f (if (rest ch) #t (if (not (= next state)) #t (= state %RANGE)))))
             (when flushed (flush state sect start runs))
             (def fresh (if (= state 0) #t flushed))
             (def sect2 (if fresh (ssh-out) sect))
             (match
               ((= next %LIST)
                 ((fn (each i) (do (ssh-put-uint64 sect2 i) (unless (= i hi) (each (+ i 1))))) lo))
               ((= next %RANGE) (do (ssh-put-uint64 sect2 lo) (ssh-put-uint64 sect2 hi)))
               (#t ()))
             (self (rest rs) next sect2 (if fresh lo start) (pair (first rs) (if fresh () runs)) hi))))
     rs 0 () 0 () 0)))

(def %strings
  (fn (_ hs)
    (def out (ssh-out))
    (List for-each (fn (_ h) ((fn (_ r) (ssh-put-string out (first r) 0 (rest r))) (ssh-krl-unhex h))) hs)
    (ssh-out-run out)))

(def %certs-put
  (fn (_ c)
    (def out (ssh-out))
    (if (str=? (first c) "") (ssh-put-uint32 out 0)
      ((fn (_ r) (ssh-put-string out (first r) 0 (rest r))) (ssh-krl-unhex (first c))))
    (ssh-put-uint32 out 0)
    (%serials-put out (List ref 1 c))
    (unless (null? (List ref 2 c))
      ((fn (_ ids) (List for-each (fn (_ i) (ssh-put-text ids i)) (List ref 2 c)) (%section out 35 (ssh-out-run ids))) (ssh-out)))
    (ssh-out-run out)))

; The KRL's bytes, (BUF . LEN); its date now when it has none.
(def ssh-krl-bytes
  (fn (_ krl now)
    (def out (ssh-out))
    (List for-each (fn (_ b) (ssh-put-byte out b)) %magic)
    (ssh-put-uint32 out 1)
    (ssh-put-uint64 out (first krl))
    (ssh-put-uint64 out (if (= (List ref 1 krl) 0) now (List ref 1 krl)))
    (ssh-put-uint64 out 0)
    (ssh-put-uint32 out 0)
    (ssh-put-text out (List ref 2 krl))
    (List for-each (fn (_ c) (%section out 1 (%certs-put c))) (List ref 3 krl))
    (List for-each
      (fn (_ k) (unless (null? (List ref (first k) krl)) (%section out (rest k) (%strings (List ref (first k) krl)))))
      (list (pair 4 2) (pair 5 3) (pair 6 5)))
    (ssh-out-run out)))

(provide ssh/krl ssh-krl-new ssh-krl? ssh-krl-read ssh-krl-why ssh-krl-file ssh-krl-bytes ssh-krl-revokes?
  ssh-krl-revoke-serials ssh-krl-revoke-id ssh-krl-revoke-hash ssh-krl-revoke-key
  ssh-krl-hex ssh-krl-sha1 ssh-krl-sha256 ssh-krl-unhex)
