; # x-ssh -- SSH on x-lang
;
; ## lib/ssh/pubkey.x -- public keys and their signatures
;
; @author [Jon Ruttan](jonruttan@gmail.com)
; @copyright 2026 Jon Ruttan
; @license MIT No Attribution (MIT-0)
;
; The public key types a signature is checked by, from their blobs as
; the wire and known_hosts and authorized_keys carry them (RFC 4253 6.6,
; RFC 5656 3.1, RFC 8332):
;
;   ssh-ed25519             string type, string the 32-byte key
;   ssh-rsa                 string type, mpint e, mpint n; signed as
;                           rsa-sha2-256 or rsa-sha2-512, PKCS#1 v1.5 over
;                           SHA-256 or SHA-512 -- the SHA-1 ssh-rsa is
;                           refused, as OpenSSH refuses it
;   ecdsa-sha2-nistp256     string type, string the curve, string the point
;   ecdsa-sha2-nistp384     (SEC 1 uncompressed); signed over SHA-256,
;   ecdsa-sha2-nistp521     SHA-384 or SHA-512 by the curve, the signature
;                           mpint r then mpint s
;
; Each has a certificate form, OpenSSH's PROTOCOL.certkeys: TYPE-cert-v01@
; openssh.com (ssh-rsa-cert-v01@openssh.com for RSA), the type, a nonce,
; the key's own parts, then the serial, user or host, the key id, the
; principals, the times it is valid between, the critical options and
; extensions, a reserved string, the CA's key and the CA's signature of
; all before it.  A certificate reads as its key, its BLOB the whole
; certificate, the CA's signature checked as it is read.
;
; A key is (KIND BLOB ...): ed25519 with the 32 bytes, rsa with e and n,
; ecdsa with the curve and the point, BLOB and each part a region (BUF
; START LEN), as x-lang's codecs take them.

(module ssh/pubkey)

(import x/codec/base64)
(import x/codec/sha256)
(import x/codec/sha384)
(import x/codec/sha512)
(import x/codec/ed25519)
(import x/codec/rsa)
(import x/codec/ecdsa)
(import ssh/bytes ssh-in ssh-in-left ssh-in-buf ssh-in-at ssh-get-uint32 ssh-get-text ssh-get-string ssh-get-bytes ssh-copy ssh-out ssh-put-text ssh-put-string ssh-put-mpint ssh-out-run
  ssh-put-uint32 ssh-put-uint64 ssh-put-bytes)

(import x/core/doors str-byte-ref char->int)
(def %byte (fn (_ s i) (char->int (str-byte-ref s i))))

(def %region (fn (_ buf r) (list buf (first r) (rest r))))

; The certificate types, each with its key's type.
(def %cert-types
  (list (pair "ssh-ed25519-cert-v01@openssh.com" "ssh-ed25519")
        (pair "ecdsa-sha2-nistp256-cert-v01@openssh.com" "ecdsa-sha2-nistp256")
        (pair "ecdsa-sha2-nistp384-cert-v01@openssh.com" "ecdsa-sha2-nistp384")
        (pair "ecdsa-sha2-nistp521-cert-v01@openssh.com" "ecdsa-sha2-nistp521")
        (pair "ssh-rsa-cert-v01@openssh.com" "ssh-rsa")))

; The key's type a certificate type is of, or ().
(def %cert-of
  (fn (_ type) ((fn (_ e) (if (null? e) () (rest e))) (List find (fn (_ e) (str=? (first e) type)) %cert-types))))

; A key type's parts read from in: (KIND . PARTS), each part a region of
; buf, or a raise naming a type not served.
(def %parts
  (fn (_ in buf type)
    (match
      ((str=? type "ssh-ed25519") (list (lit ed25519) (ssh-get-bytes in)))
      ((str=? type "ssh-rsa")
        (do (def e (ssh-get-string in))
            (def n (ssh-get-string in))
            (list (lit rsa) (%region buf e) (%region buf n))))
      ((List any? (fn (_ c) (str=? type (Str8 append "ecdsa-sha2-" c))) (list "nistp256" "nistp384" "nistp521"))
        (do (def curve (ssh-get-text in))
            (def q (ssh-get-string in))
            (unless (str=? type (Str8 append "ecdsa-sha2-" curve))
              (Err raise 'value (Str8 append "ssh: an ECDSA key whose curve is not its type's: " curve) ()))
            (list (lit ecdsa) curve (%region buf q))))
      (#t (Err raise 'value (Str8 append "ssh: a key of a type not served: " type) ())))))

; A key from its blob's region, or a raise naming a type not served.  A
; certificate's CA signature is checked as it is read: one that does not
; check, or a CA key that is itself a certificate, is refused.
(def ssh-pubkey-of
  (fn (_ buf start len)
    (def in (ssh-in buf start len))
    (def type (ssh-get-text in))
    (def blob (list buf start len))
    (def plain (%cert-of type))
    (if (null? plain)
      ((fn (_ parts) (pair (first parts) (pair blob (rest parts)))) (%parts in buf type))
      (do (ssh-get-string in)
          (def parts (%parts in buf plain))
          (def c (%cert-read in))
          (def ca (List ref 8 c))
          (when (ssh-pubkey-cert? ca) (Err raise 'value "ssh: a certificate whose CA key is a certificate" ()))
          (unless (ssh-pubkey-verify? ca (List ref 10 c) (list buf start (- (List ref 9 c) start)))
            (Err raise 'value "ssh: a certificate whose CA signature does not check" ()))
          (pair (first parts) (pair blob (rest parts)))))))

; A uint64 read: a count of seconds or a serial; one past 2^63 is the
; most there is, as a certificate valid forever says it.
(def %forever 9223372036854775807)
(def %get-uint64
  (fn (_ in)
    (def hi (ssh-get-uint32 in))
    (def lo (ssh-get-uint32 in))
    (if (>= hi 2147483648) %forever (+ (* hi 4294967296) lo))))

; A list of (NAME . DATA) pairs packed in a string's region, DATA the
; inner string's text, "" when there is none.
(def %pairs
  (fn (_ buf r)
    (def in (ssh-in buf (first r) (rest r)))
    ((fn (self acc)
       (if (= (ssh-in-left in) 0) (List reverse acc)
         (do (def name (ssh-get-text in))
             (def data (ssh-get-string in))
             (def text (if (< (rest data) 4) "" (ssh-get-text (ssh-in buf (first data) (rest data)))))
             (self (pair (pair name text) acc)))))
     ())))

; A certificate's body after its key, read from in: (SERIAL TYPE KEY-ID
; PRINCIPALS AFTER BEFORE CRITICAL EXTENSIONS CA SIGNED-END SIGNATURE),
; TYPE 1 user and 2 host, CRITICAL and EXTENSIONS (NAME . DATA) lists, CA
; the CA's key, SIGNED-END where the CA's signature begins, SIGNATURE its
; region.  A type neither user nor host is refused.
(def %cert-read
  (fn (_ in)
    (def buf (ssh-in-buf in))
    (def serial (%get-uint64 in))
    (def kind (ssh-get-uint32 in))
    (def id (ssh-get-text in))
    (def pr (ssh-get-string in))
    (def principals
      ((fn (self pin acc) (if (= (ssh-in-left pin) 0) (List reverse acc) (self pin (pair (ssh-get-text pin) acc))))
       (ssh-in buf (first pr) (rest pr)) ()))
    (def after (%get-uint64 in))
    (def before (%get-uint64 in))
    (def crit (%pairs buf (ssh-get-string in)))
    (def exts (%pairs buf (ssh-get-string in)))
    (ssh-get-string in)
    (def car (ssh-get-string in))
    (def ca (ssh-pubkey-of buf (first car) (rest car)))
    (def end (ssh-in-at in))
    (def sig (ssh-get-string in))
    (unless (if (= kind 1) #t (= kind 2)) (Err raise 'value "ssh: a certificate neither user nor host" ()))
    (list serial kind id principals after before crit exts ca end (%region buf sig))))

; Whether a key is a certificate.
(def ssh-pubkey-cert?
  (fn (_ key) (not (null? (%cert-of (ssh-pubkey-type key))))))

; A certificate's parts, as %cert-read gives them, read again from its
; blob (its signature was checked when it was first read).
(def ssh-pubkey-cert
  (fn (_ key)
    (def b (ssh-pubkey-blob key))
    (def in (ssh-in (first b) (List ref 1 b) (List ref 2 b)))
    (def type (ssh-get-text in))
    (ssh-get-string in)
    (%parts in (first b) (%cert-of type))
    (%cert-read in)))

; The key a certificate is of, its own blob made from its parts; a key
; that is not a certificate is itself.
(def ssh-pubkey-plain
  (fn (_ key)
    (if (not (ssh-pubkey-cert? key)) key
      (do (def out (ssh-out))
          (ssh-put-text out (%plain-type key))
          (def put (fn (_ r) (ssh-put-string out (first r) (List ref 1 r) (List ref 2 r))))
          (match
            ((eq? (first key) (lit ed25519)) (ssh-put-string out (List ref 2 key) 0 32))
            ((eq? (first key) (lit rsa)) (do (put (List ref 2 key)) (put (List ref 3 key))))
            (#t (do (ssh-put-text out (List ref 2 key)) (put (List ref 3 key)))))
          (def r (ssh-out-run out))
          (ssh-pubkey-of (first r) 0 (rest r))))))

; A certificate of a plain key, signed by a CA's identity (PROTOCOL.certkeys):
; SERIAL, KIND 1 user or 2 host, ID, PRINCIPALS a list of names, AFTER and
; BEFORE unix seconds -- BEFORE -1, every bit set, for forever -- CRITICAL
; and EXTENSIONS ((NAME . VALUE) ...) in the order written, VALUE () for a
; flag, and NONCE 32 bytes.  The CA signs with the first algorithm its key
; verifies, rsa-sha2-512 for RSA, as OpenSSH's ssh-keygen signs.  Answers
; the certificate, read back as any is, its signature checked.
(def ssh-pubkey-certify
  (fn (_ key ca serial kind id principals after before critical extensions nonce)
    (def b (ssh-pubkey-blob key))
    (def in (ssh-in (first b) (List ref 1 b) (List ref 2 b)))
    (def type (ssh-get-text in))
    (def at (ssh-in-at in))
    (def end (+ (List ref 1 b) (List ref 2 b)))
    (def out (ssh-out))
    (def packed
      (fn (_ put items)
        (def o (ssh-out))
        (List for-each (fn (_ x) (put o x)) items)
        ((fn (_ r) (ssh-put-string out (first r) 0 (rest r))) (ssh-out-run o))))
    (def option
      (fn (_ o p)
        (ssh-put-text o (first p))
        (if (null? (rest p)) (ssh-put-string o "" 0 0)
          ((fn (_ v) (ssh-put-text v (rest p)) ((fn (_ r) (ssh-put-string o (first r) 0 (rest r))) (ssh-out-run v))) (ssh-out)))))
    (ssh-put-text out (first (List find (fn (_ e) (str=? (rest e) type)) %cert-types)))
    (ssh-put-string out nonce 0 32)
    (ssh-put-bytes out (first b) at (- end at))
    (ssh-put-uint64 out serial)
    (ssh-put-uint32 out kind)
    (ssh-put-text out id)
    (packed ssh-put-text principals)
    (ssh-put-uint64 out after)
    (ssh-put-uint64 out before)
    (packed option critical)
    (packed option extensions)
    (ssh-put-string out "" 0 0)
    (def cb (ssh-pubkey-blob (ssh-identity-pubkey ca)))
    (ssh-put-string out (first cb) (List ref 1 cb) (List ref 2 cb))
    (def body (ssh-out-run out))
    (def sig (ssh-identity-sign ca (list (first body) 0 (rest body)) (first (ssh-pubkey-algorithms (ssh-identity-pubkey ca)))))
    (def whole (ssh-out))
    (ssh-put-bytes whole (first body) 0 (rest body))
    (ssh-put-string whole (first sig) (List ref 1 sig) (List ref 2 sig))
    ((fn (_ w) (ssh-pubkey-of (first w) 0 (rest w))) (ssh-out-run whole))))

; Whether a certificate may stand for name now: of the type wanted (host
; or user), within its times, naming principals and name among them --
; as a pattern for a host, exactly for a user -- and for a host no
; critical options; a user certificate with name () for any principal.
; () when it may, else the reason in OpenSSH's words.
(def ssh-cert-check
  (fn (_ key host? name now)
    (def c (ssh-pubkey-cert key))
    (def principals (List ref 3 c))
    (match
      ((not (= (List ref 1 c) (if host? 2 1)))
        (if host? "Certificate invalid: not a host certificate" "Certificate invalid: not a user certificate"))
      ((< now (List ref 4 c)) "Certificate invalid: not yet valid")
      ((>= now (List ref 5 c)) "Certificate invalid: expired")
      ((null? principals) "Certificate lacks principal list")
      ((if (null? name) (not host?) #f) ())
      ((null? (List find (fn (_ p) (if host? (ssh-wild? p name) (str=? p name))) principals))
        "Certificate invalid: name is not a listed principal")
      ((if host? (not (null? (List ref 6 c))) #f) "Certificate contains unsupported critical options")
      (#t ()))))

; Whether a pattern matches a string: `*` any run of characters, `?` any
; one, as OpenSSH's match_pattern says.
(def ssh-wild?
  (fn (_ p s)
    (def pn (Str8 length p))
    (def sn (Str8 length s))
    ((fn (self i j)
       (match
         ((= i pn) (= j sn))
         ((= (str-byte-ref p i) #\*) (if (self (+ i 1) j) #t (if (< j sn) (self i (+ j 1)) #f)))
         ((= j sn) #f)
         ((if (= (str-byte-ref p i) #\?) #t (= (str-byte-ref p i) (str-byte-ref s j))) (self (+ i 1) (+ j 1)))
         (#t #f)))
     0 0)))

(def ssh-pubkey-blob (fn (_ key) (List ref 1 key)))

; The type of the key itself, a certificate's key's type for a certificate.
(def %plain-type
  (fn (_ key)
    (match ((eq? (first key) (lit ed25519)) "ssh-ed25519")
           ((eq? (first key) (lit rsa)) "ssh-rsa")
           (#t (Str8 append "ecdsa-sha2-" (List ref 2 key))))))

; The type a key's blob and known_hosts name it by, a certificate's type
; for a certificate.
(def ssh-pubkey-type
  (fn (_ key)
    (def b (ssh-pubkey-blob key))
    (ssh-get-text (ssh-in (first b) (List ref 1 b) (List ref 2 b)))))

; The type as OpenSSH's messages spell it: ED25519, RSA, ECDSA, with
; -CERT after for a certificate.
(def ssh-pubkey-label
  (fn (_ key)
    (Str8 append (match ((eq? (first key) (lit ed25519)) "ED25519") ((eq? (first key) (lit rsa)) "RSA") (#t "ECDSA"))
                 (if (ssh-pubkey-cert? key) "-CERT" ""))))

; The key's size in bits: RSA's modulus's, the curve's, Ed25519's 256.
(def ssh-pubkey-bits
  (fn (_ key)
    (match
      ((eq? (first key) (lit ed25519)) 256)
      ((eq? (first key) (lit ecdsa))
        (match ((str=? (List ref 2 key) "nistp256") 256) ((str=? (List ref 2 key) "nistp384") 384) (#t 521)))
      (#t (do (def n (List ref 3 key))
              (def buf (first n)) (def at (List ref 1 n)) (def len (List ref 2 n))
              ; past the leading zero bytes, then the first byte's bits
              ((fn (self i)
                 (if (= i len) 0
                   (if (= (%byte buf (+ at i)) 0) (self (+ i 1))
                     (+ (* 8 (- len i 1))
                        ((fn (self b k) (if (= b 0) k (self (/ (- b (& b 1)) 2) (+ k 1)))) (%byte buf (+ at i)) 0)))))
               0))))))

; An ECDSA curve's name in SSH, nistp256, nistp384 or nistp521, as
; x-lang's Ecdsa names it, p256, p384 or p521; () for another.
(def ssh-ecdsa-curve
  (fn (_ name)
    (match ((str=? name "nistp256") (lit p256)) ((str=? name "nistp384") (lit p384)) ((str=? name "nistp521") (lit p521)) (#t ()))))

; The hash a curve is signed over (RFC 5656 6.2.1).
(def %curve-hash
  (fn (_ c) (match ((eq? c (lit p256)) (lit sha256)) ((eq? c (lit p384)) (lit sha384)) (#t (lit sha512)))))

; The signature algorithms a key verifies, ours first.
(def ssh-pubkey-algorithms
  (fn (_ key)
    (if (eq? (first key) (lit rsa)) (list "rsa-sha2-512" "rsa-sha2-256") (list (%plain-type key)))))

; A digest of a region as a region of its own.
(def %digest
  (fn (_ hash data)
    (def bytes (ssh-copy (first data) (List ref 1 data) (List ref 2 data)))
    (def n (List ref 2 data))
    (match ((eq? hash (lit sha256)) (list (Sha256 bytes-n bytes n) 0 32))
           ((eq? hash (lit sha384)) (list (Sha384 bytes-n bytes n) 0 48))
           (#t (list (Sha512 bytes-n bytes n) 0 64)))))

; Whether a signature blob's region is key's over data's region: the
; algorithm one the key verifies, and the signature checked.
(def ssh-pubkey-verify?
  (fn (_ key sig data)
    (guard (e #f)
      (def in (ssh-in (first sig) (List ref 1 sig) (List ref 2 sig)))
      (def alg (ssh-get-text in))
      (def s (ssh-get-string in))
      (def buf (first sig))
      (match
        ((not (List any? (fn (_ a) (str=? a alg)) (ssh-pubkey-algorithms key))) #f)
        ((eq? (first key) (lit ed25519))
          (if (= (rest s) 64)
            (Ed25519 verify (List ref 2 key) (ssh-copy buf (first s) 64) (first data) (List ref 1 data) (List ref 2 data))
            #f))
        ((eq? (first key) (lit rsa))
          (do (def hash (if (str=? alg "rsa-sha2-512") (lit sha512) (lit sha256)))
              (Rsa verify-pkcs1 (List ref 3 key) (List ref 2 key) hash (%digest hash data) (%region buf s))))
        (#t
          (do (def curve (List ref 2 key))
              (def rs (ssh-in buf (first s) (rest s)))
              (def r (ssh-get-string rs))
              (def t (ssh-get-string rs))
              (match
                ((not (null? (ssh-ecdsa-curve curve)))
                  ((fn (_ c) (Ecdsa verify c (List ref 3 key) (%digest (%curve-hash c) data) (%region buf r) (%region buf t))) (ssh-ecdsa-curve curve)))
                (#t #f))))))))

; --- identities: keys with their secret halves ----------------------------
;
; An identity is (KEY SECRET COMMENT): KEY the public key as above, SECRET
; the Ed25519 key's 32-byte seed, an RSA key's (N D E IQMP P Q) or an ECDSA key's
; (CURVE D), N and D regions, CURVE p256, p384 or p521.

(def ssh-identity-pubkey (fn (_ id) (first id)))
(def ssh-identity-comment (fn (_ id) (List ref 2 id)))

; A signature blob by an identity over data's region, with alg -- one of
; (ssh-pubkey-algorithms of its key) -- as a region: string alg, string the
; signature (RFC 8332 3; RFC 5656 3.1.2, mpint r and mpint s within).
; A SECRET (agent . SIGNER) is an agent's key: SIGNER signs, as the agent
; is asked to.
(def ssh-identity-sign
  (fn (_ id data alg)
    (def key (first id))
    (def secret (List ref 1 id))
    (if (if (pair? secret) (eq? (first secret) (lit agent)) #f) ((rest secret) data alg)
      (%sign key secret data alg))))

(def %sign
  (fn (_ key secret data alg)
    (def out (ssh-out))
    (ssh-put-text out alg)
    (match
      ((eq? (first key) (lit ed25519))
        (ssh-put-string out (Ed25519 sign secret (first data) (List ref 1 data) (List ref 2 data)) 0 64))
      ((eq? (first key) (lit rsa))
        (do (def hash (if (str=? alg "rsa-sha2-512") (lit sha512) (lit sha256)))
            (def sig (Rsa sign-pkcs1 (first secret) (List ref 1 secret) hash (%digest hash data)))
            (ssh-put-string out (first sig) (List ref 1 sig) (List ref 2 sig))))
      (#t
        (do (def curve (first secret))
            (def rs (Ecdsa sign curve (List ref 1 secret) (%digest (%curve-hash curve) data)))
            (def inner (ssh-out))
            (ssh-put-mpint inner (first (first rs)) (List ref 1 (first rs)) (List ref 2 (first rs)))
            ((fn (_ s) (ssh-put-mpint inner (first s) (List ref 1 s) (List ref 2 s))) (first (rest rs)))
            (def ir (ssh-out-run inner))
            (ssh-put-string out (first ir) 0 (rest ir)))))
    ((fn (_ r) (list (first r) 0 (rest r))) (ssh-out-run out))))

; A key's blob in base64, as known_hosts and authorized_keys spell it.
(def ssh-pubkey-base64
  (fn (_ key)
    (def b (ssh-pubkey-blob key))
    (def buf (first b)) (def at (List ref 1 b))
    (Base64 encode-bytes ((fn (self i acc) (if (< i 0) acc (self (- i 1) (pair (%byte buf (+ at i)) acc)))) (- (List ref 2 b) 1) ()))))

; A key from an authorized_keys or .pub line's two words, TYPE BASE64, or
; () when it is not a type served or does not read.
(def ssh-pubkey-of-line
  (fn (_ type b64)
    (guard (e ())
      (def bs (Base64 decode-bytes b64))
      (def n (List length bs))
      (def buf ((prim-ref (lit str) (lit make)) (+ n 1)))
      (def p ((prim-ref (lit str) (lit ->ptr)) buf))
      ((fn (self i bs) (unless (null? bs) (do ((prim-ref (lit ptr) (lit set!)) p i (first bs) 1) (self (+ i 1) (rest bs))))) 0 bs)
      (def key (ssh-pubkey-of buf 0 n))
      (if (str=? (ssh-pubkey-type key) type) key ()))))

(provide ssh/pubkey ssh-pubkey-of ssh-pubkey-of-line ssh-pubkey-blob ssh-pubkey-type ssh-pubkey-label ssh-pubkey-bits
  ssh-pubkey-algorithms ssh-pubkey-verify? ssh-pubkey-base64 ssh-identity-pubkey ssh-identity-comment ssh-identity-sign
  ssh-ecdsa-curve ssh-pubkey-cert? ssh-pubkey-cert ssh-pubkey-plain ssh-pubkey-certify ssh-cert-check ssh-wild?)
