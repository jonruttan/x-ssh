; # x-ssh -- SSH on x-lang
;
; ## lib/ssh/keygen.x -- ssh-keygen: keys made, shown and rewritten
;
; @author [Jon Ruttan](jonruttan@gmail.com)
; @copyright 2026 Jon Ruttan
; @license MIT No Attribution (MIT-0)
;
; What OpenSSH's ssh-keygen does with a key: make an Ed25519 one from 32
; random bytes, an ECDSA one on P-256, P-384 or P-521, or an RSA one of
; two random primes, and write it in OpenSSH's private key format,
; sealed under a passphrase when one is given, FILE.pub beside it the
; public line authorized_keys and known_hosts take, then say so with its
; fingerprint -- SHA256 of the key's blob in unpadded base64 -- and its
; randomart; print a key file's public line (-y) or fingerprint (-l);
; rewrite one under a new passphrase or none (-p), which turns a
; Dropbear key file into OpenSSH's; make the host keys a server wants
; (-A); find or remove a host in known_hosts (-F, -R); and write a key
; revocation list, or check keys against one (-k, -Q).

(module ssh/keygen)

(import x/type/vector)
(import x/sys/file)
(import x/sys/posix)
(import x/codec/hex)
(import x/codec/base64)
(import x/codec/sha256)
(import x/codec/ed25519)
(import x/codec/aes)
(import x/codec/bcrypt)
(import x/codec/ecdsa)
(import x/codec/rsa)
(import ssh/krl ssh-krl-new ssh-krl-file ssh-krl-read ssh-krl-why ssh-krl-bytes ssh-krl-revokes? ssh-krl-revoke-serials ssh-krl-revoke-id
  ssh-krl-revoke-hash ssh-krl-revoke-key ssh-krl-hex ssh-krl-sha1 ssh-krl-sha256 ssh-krl-unhex)
(import ssh/bytes ssh-out ssh-put-byte ssh-put-text ssh-put-string ssh-put-uint32 ssh-put-bytes ssh-put-mpint ssh-out-run
  ssh-in ssh-get-uint32 ssh-get-string ssh-get-text ssh-copy)
(import ssh/transport ssh-random)
(import ssh/ask ssh-ask-secret)
(import ssh/keys ssh-key-file-sealed? ssh-identity-read-file ssh-pubkey-of-key-file
  ssh-key-wrong-passphrase)
(import ssh/known ssh-known-find ssh-known-remove!)
(import ssh/pubkey ssh-pubkey-of ssh-pubkey-of-line ssh-pubkey-blob ssh-pubkey-type ssh-pubkey-label ssh-pubkey-bits ssh-ecdsa-curve
  ssh-pubkey-base64 ssh-identity-pubkey ssh-identity-comment ssh-pubkey-cert? ssh-pubkey-certify)
(import ssh/config ssh-config-cidrs)
(import x/sys/date)

(import x/core/doors str-byte-ref char->int str-byte-len str-make str->ptr ptr-set! obj-ref obj-set!)
(def %cvt (prim-ref (lit convert) (lit to)))
(def %num (fn (_ n) (%cvt n (Type named STRING) 10)))

(def %say (fn (_ fd text) (File write fd text (str-byte-len text))))

(def %bytes
  (fn (_ s n)
    ((fn (self i acc) (if (< i 0) acc (self (- i 1) (pair (char->int (str-byte-ref s i)) acc))))
     (- n 1) ())))

; The public key's blob: string "ssh-ed25519", string the 32 bytes.
(def %blob
  (fn (_ pub)
    (def out (ssh-out))
    (ssh-put-text out "ssh-ed25519")
    (ssh-put-string out pub 0 32)
    (ssh-out-run out)))

; The public line: type, blob in base64, and the comment when there is one.
(def ssh-key-public-line
  (fn (_ pub comment)
    (def b (%blob pub))
    (Str8 append "ssh-ed25519 " (Base64 encode-bytes (%bytes (first b) (rest b)))
                 (if (if (null? comment) #t (= (Str8 length comment) 0)) "" (Str8 append " " comment)))))

; A blob's SHA256 digest, as bytes: the blob a region (BUF START LEN).
(def %digest
  (fn (_ b) (Hex decode-bytes (Sha256 hex-n (ssh-copy (first b) (List ref 1 b) (List ref 2 b)) (List ref 2 b)))))

(def %blob-region (fn (_ pub) ((fn (_ b) (list (first b) 0 (rest b))) (%blob pub))))

; The fingerprint: "SHA256:" and a blob's digest in base64, unpadded;
; an Ed25519 key's from its 32 bytes.
(def ssh-blob-fingerprint
  (fn (_ b) (Str8 append "SHA256:" (Str8 sub 0 43 (Base64 encode-bytes (%digest b))))))

(def ssh-key-fingerprint (fn (_ pub) (ssh-blob-fingerprint (%blob-region pub))))

; The digest's randomart, OpenSSH's drunken bishop: from the middle of a
; 17 by 9 field, each byte's four 2-bit pairs, low first, step a
; diagonal, each square visited counting up a symbol; S where it began, E
; where it ended.  The title is the key's type and size, [RSA 3072].
(def ssh-blob-randomart
  (fn (_ b title)
    (def w 17) (def h 9)
    (def symbols " .o+=*BOX@%&#/^SE")
    (def field (Vector make (* w h) 0))
    (def at (fn (_ x y) (+ 1 x (* w y))))
    (def clamp (fn (_ v hi) (if (< v 0) 0 (if (> v hi) hi v))))
    (def end
      (List fold
        (fn (_ xy byte)
          ((fn (self k b xy)
             (if (= k 4) xy
               (do (def x (clamp (+ (first xy) (if (= (& b 1) 0) -1 1)) (- w 1)))
                   (def y (clamp (+ (rest xy) (if (= (& b 2) 0) -1 1)) (- h 1)))
                   (when (< (obj-ref field (at x y)) 14) (obj-set! field (at x y) (+ (obj-ref field (at x y)) 1)))
                   (self (+ k 1) (/ (- b (& b 3)) 4) (pair x y)))))
           0 byte xy))
        (pair 8 4) (%digest b)))
    (obj-set! field (at 8 4) 15)
    (obj-set! field (at (first end) (rest end)) 16)
    (def border
      (fn (_ title)
        (def pad (/ (- w (Str8 length title) (& (- w (Str8 length title)) 1)) 2))
        (Str8 append "+" (Str8 repeat pad "-") title (Str8 repeat (- w pad (Str8 length title)) "-") "+")))
    (Str8 join "\n"
      (List append
        (list (border title))
        (List map (fn (_ y) (Str8 append "|" (Str8 join "" (List map (fn (_ x) (Str8 sub (obj-ref field (at x y)) 1 symbols)) (List range 0 w))) "|"))
          (List range 0 h))
        (list (border "[SHA256]") "")))))

(def ssh-key-randomart (fn (_ pub) (ssh-blob-randomart (%blob-region pub) "[ED25519 256]")))

; A base64 text in lines of 70 columns, each ended.
(def %lines
  (fn (self s)
    (if (<= (Str8 length s) 70) (Str8 append s "\n")
      (Str8 append (Str8 sub 0 70 s) "\n" (self (Str8 sub 70 (- (Str8 length s) 70) s))))))

; An identity (ssh/pubkey's) as an OpenSSH private key file's text: the
; public blob, then the private section -- two check ints one random
; number, the type, the key's own parts, the comment, and padding 1, 2,
; 3 and on to the cipher's block, eight bytes unsealed.  The parts are
; Ed25519's public key and secret-then-public; ECDSA's curve, point and
; mpint d; RSA's mpint n, e, d, iqmp, p, q.  Under a passphrase, lock
; (PASS ROUNDS), the section is sealed as OpenSSH's ssh-keygen seals it:
; aes256-ctr, its 32-byte key and 16-byte counter block what bcrypt-pbkdf
; derives from the passphrase and 16 random bytes of salt over the
; rounds, padded to 16.
(def ssh-identity-openssh-text
  (fn (_ id comment . lock)
    (def pass (if (null? lock) "" (first lock)))
    (def sealed (> (str-byte-len pass) 0))
    (def key (ssh-identity-pubkey id))
    (def secret (List ref 1 id))
    (def b (ssh-pubkey-blob key))
    (def bin (ssh-in (first b) (List ref 1 b) (List ref 2 b)))
    (def type (ssh-get-text bin))
    (def check (ssh-random 4))
    (def mp (fn (_ out r) (ssh-put-mpint out (first r) (List ref 1 r) (List ref 2 r))))
    (def pr (ssh-out))
    (ssh-put-bytes pr check 0 4)
    (ssh-put-bytes pr check 0 4)
    (ssh-put-text pr type)
    (match
      ((str=? type "ssh-ed25519")
        (do (def pk (ssh-get-string bin))
            (ssh-put-string pr (first b) (first pk) 32)
            (ssh-put-uint32 pr 64)
            (ssh-put-bytes pr secret 0 32)
            (ssh-put-bytes pr (first b) (first pk) 32)))
      ((str=? type "ssh-rsa")
        (do (mp pr (first secret)) (mp pr (List ref 2 secret)) (mp pr (List ref 1 secret))
            (mp pr (List ref 3 secret)) (mp pr (List ref 4 secret)) (mp pr (List ref 5 secret))))
      (#t
        (do (def curve (ssh-get-text bin))
            (def q (ssh-get-string bin))
            (ssh-put-text pr curve)
            (ssh-put-string pr (first b) (first q) (rest q))
            (mp pr (List ref 1 secret)))))
    (ssh-put-text pr (if (null? comment) "" comment))
    (def mask (if sealed 15 7))
    ((fn (self i) (unless (= 0 (& (rest (ssh-out-run pr)) mask)) (do (ssh-put-byte pr i) (self (+ i 1))))) 1)
    (def p (ssh-out-run pr))
    (def opts (ssh-out))
    (def salt (if sealed (ssh-random 16) ()))
    (when sealed
      (do (ssh-put-string opts salt 0 16)
          (ssh-put-uint32 opts (List ref 1 lock))))
    (def o (ssh-out-run opts))
    (def section
      (if (not sealed) (first p)
        ((fn (_ kiv) (Aes ctr kiv 32 (ssh-copy kiv 32 16) (first p) 0 (rest p)))
         (Bcrypt pbkdf pass (str-byte-len pass) salt 16 (List ref 1 lock) 48))))
    (def out (ssh-out))
    (ssh-put-bytes out "openssh-key-v1" 0 14)
    (ssh-put-byte out 0)
    (ssh-put-text out (if sealed "aes256-ctr" "none"))
    (ssh-put-text out (if sealed "bcrypt" "none"))
    (ssh-put-string out (first o) 0 (rest o))
    (ssh-put-uint32 out 1)
    (ssh-put-string out (first b) (List ref 1 b) (List ref 2 b))
    (ssh-put-string out section 0 (rest p))
    (def r (ssh-out-run out))
    (Str8 append "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                 (%lines (Base64 encode-bytes (%bytes (first r) (rest r))))
                 "-----END OPENSSH PRIVATE KEY-----\n")))

; An Ed25519 key's 32 bytes as ssh/pubkey's key.
(def %ed25519-key (fn (_ pub) ((fn (_ b) (ssh-pubkey-of (first b) 0 (rest b))) (%blob pub))))

; The Ed25519 key's file text from its two halves, as above.
(def ssh-key-openssh-text
  (fn (_ seed pub comment . lock)
    (def id (list (%ed25519-key pub) seed comment))
    (if (null? lock) (ssh-identity-openssh-text id comment)
      (ssh-identity-openssh-text id comment (first lock) (List ref 1 lock)))))

; A key's public line: its type, its blob in base64, and the comment when
; there is one.
(def %public-line
  (fn (_ key comment)
    (Str8 append (ssh-pubkey-type key) " " (ssh-pubkey-base64 key)
                 (if (if (null? comment) #t (= (Str8 length comment) 0)) "" (Str8 append " " comment)))))

; A key's size, fingerprint and type, as -l and making a key say them,
; and its randomart's title.
(def %bits (fn (_ key) (%num (ssh-pubkey-bits key))))
(def %title (fn (_ key) (Str8 append "[" (ssh-pubkey-label key) " " (%bits key) "]")))
(def %art (fn (_ key) (ssh-blob-randomart (ssh-pubkey-blob key) (%title key))))
(def %print (fn (_ key) (ssh-blob-fingerprint (ssh-pubkey-blob key))))

; text written to path with mode, made or truncated; #f when it cannot be.
(def %write
  (fn (_ path text mode)
    (def fd (File open path (list (lit wronly) (lit creat) (lit trunc)) mode))
    (if (< fd 0) #f
      (do (File chmod path mode)
          (def n (File write fd text (str-byte-len text)))
          (File close fd)
          (= n (str-byte-len text))))))

; A new identity of a type: ed25519, from 32 random bytes; rsa of bits
; bits, from x-lang's Rsa generate; ecdsa on a curve of bits 256, 384 or
; 521, d random bytes of its length -- P-521's top byte cut to its one
; bit -- tried until one lies in 1..n-1.
(def ssh-identity-make
  (fn (_ type bits)
    (match
      ((str=? type "ed25519")
        ((fn (_ seed) (list (%ed25519-key (Ed25519 public seed)) seed "")) (ssh-random 32)))
      ((str=? type "rsa")
        (do (def k (Rsa generate bits))
            (def mp (fn (_ out r) (ssh-put-mpint out (first r) (List ref 1 r) (List ref 2 r))))
            (def out (ssh-out))
            (ssh-put-text out "ssh-rsa")
            (mp out (List ref 1 k))
            (mp out (first k))
            (def r (ssh-out-run out))
            (list (ssh-pubkey-of (first r) 0 (rest r))
                  (list (first k) (List ref 2 k) (List ref 1 k) (List ref 3 k) (List ref 4 k) (List ref 5 k))
                  "")))
      (#t
        (do (def name (Str8 append "nistp" (%num bits)))
            (def curve (ssh-ecdsa-curve name))
            (def len (match ((= bits 521) 66) ((= bits 384) 48) (#t 32)))
            ((fn (self)
               (def d (ssh-random len))
               (when (= bits 521) (ptr-set! (str->ptr d) 0 (& (char->int (str-byte-ref d 0)) 1) 1))
               (def q (guard (e ()) (Ecdsa public curve (list d 0 len))))
               (if (null? q) (self)
                 (do (def out (ssh-out))
                     (ssh-put-text out (Str8 append "ecdsa-sha2-" name))
                     (ssh-put-text out name)
                     (ssh-put-string out (first q) (List ref 1 q) (List ref 2 q))
                     (def r (ssh-out-run out))
                     (list (ssh-pubkey-of (first r) 0 (rest r)) (list curve (list d 0 len)) ""))))))))))

; A key of a type made and written to path, sealed under lock (PASS
; ROUNDS) when one is given, path.pub beside it: its public key, or #f
; when a file could not be written.
(def ssh-keygen-make
  (fn (_ path comment type bits . lock)
    (def id (ssh-identity-make type bits))
    (def key (ssh-identity-pubkey id))
    (def text (if (null? lock) (ssh-identity-openssh-text id comment)
                (ssh-identity-openssh-text id comment (first lock) (List ref 1 lock))))
    (if (if (%write path text 384)
          (%write (Str8 append path ".pub") (Str8 append (%public-line key comment) "\n") 420) #f)
      key #f)))

; The comment OpenSSH gives a key it makes: user@host.
(def %default-comment
  (fn (_)
    (def user (Sys getenv "USER"))
    (def node (List find (fn (_ p) (eq? (first p) (lit nodename))) (Sys uname)))
    (Str8 append (if (null? user) "" user) "@" (if (null? node) "" (rest node)))))

; A line read from standard input -- the platform keeps it on fd 3 -- or
; () at its end.
(def %read-line
  (fn (_)
    (def one (str-make 1))
    ((fn (self acc)
       (if (< (guard (e -1) (File read 3 one 1)) 1)
         (if (null? acc) () (Str8 join "" (List reverse acc)))
         (if (= (char->int (str-byte-ref one 0)) 10) (Str8 join "" (List reverse acc))
           (self (pair (Str8 sub 0 1 one) acc)))))
     ())))

; A passphrase asked for as ssh-keygen's read_passphrase asks, standard
; input allowed; "" when there is none.
(def %secret (fn (_ text) ((fn (_ a) (if (null? a) "" a)) (ssh-ask-secret text #t))))

; The default key file of a type: ~/.ssh/id_ed25519, id_ecdsa, id_rsa.
(def %home-key (fn (_ type) (Str8 append (Sys getenv "HOME") "/.ssh/id_" type)))

; The file named, or the one asked for, the default when the answer is
; empty.
(def %file
  (fn (_ file question . type)
    (def home (%home-key (if (null? type) "ed25519" (first type))))
    (if (not (null? file)) file
      (do (%say 1 (Str8 append question " (" home "): "))
          (def a (%read-line))
          (if (if (null? a) #t (= (Str8 length a) 0)) home a)))))

; A key made: the file asked for when not named, one already there kept
; unless the answer is y, the passphrase asked for when -N gives none --
; twice, and again until the two agree, unless the first is empty -- and
; the key sealed under it over rounds of bcrypt-pbkdf.
(def %generate
  (fn (_ file comment passphrase quiet rounds type bits)
    (unless quiet (%say 1 (Str8 append "Generating public/private " type " key pair.\n")))
    (def path (%file file "Enter file in which to save the key" type))
    (def slash ((fn (self i) (if (< i 0) () (if (= (str-byte-ref path i) #\/) i (self (- i 1))))) (- (Str8 length path) 1)))
    (def dir (if (if (null? slash) #t (= slash 0)) () (Str8 sub 0 slash path)))
    (when (if (null? file) (if (null? dir) #f (not (File exists? dir))) #f)
      (do (File mkdir dir 448) (%say 1 (Str8 append "Created directory '" dir "'.\n"))))
    (def overwrite
      (if (not (File exists? path)) #t
        (do (%say 1 (Str8 append path " already exists.\nOverwrite (y/n)? "))
            (def a (%read-line))
            (if (null? a) #f (if (> (Str8 length a) 0) (if (= (str-byte-ref a 0) #\y) #t (= (str-byte-ref a 0) #\Y)) #f)))))
    (def pass
      (match
        ((not overwrite) "")
        ((not (null? passphrase)) passphrase)
        (#t ((fn (self)
               (def a (%secret (Str8 append "Enter passphrase for \"" path "\" (empty for no passphrase): ")))
               (if (= (Str8 length a) 0) a
                 (if (str=? a (%secret "Enter same passphrase again: ")) a
                   (do (%say 1 "Passphrases do not match.  Try again.\n") (self)))))))))
    (def c (if (null? comment) (%default-comment) comment))
    (if (not overwrite) 1
      (do (def key (if (= (Str8 length pass) 0) (ssh-keygen-make path c type bits) (ssh-keygen-make path c type bits pass rounds)))
          (if (not key)
            (do (%say 2 (Str8 append "Saving key \"" path "\" failed\n")) 1)
            (do (unless quiet
                  (%say 1 (Str8 append "Your identification has been saved in " path "\n"
                                       "Your public key has been saved in " path ".pub\n"
                                       "The key fingerprint is:\n" (%print key) " " c "\n"
                                       "The key's randomart image is:\n" (%art key))))
                0))))))

; A key file read: (ID KEY COMMENT), ID the identity or () -- a public
; line's file has none -- KEY its public key, of any type served; () when
; it holds no key this tool reads.  A sealed key is opened with the
; passphrase (ask) answers, or read for its public half alone, comment
; (), when ask is (); wrong when the passphrase is.
(def %read-key
  (fn (_ path ask)
    (def text (guard (e ()) (File read-all path)))
    (def ws (if (null? text) () (List filter (fn (_ w) (> (Str8 length w) 0)) (Str8 split " " (first (Str8 split "\n" text))))))
    (def line (if (< (List length ws) 2) () (ssh-pubkey-of-line (first ws) (List ref 1 ws))))
    (match
      ((null? text) ())
      ((not (null? line)) (list () line (Str8 join " " (List drop 2 ws))))
      (#t
        (guard (e (if (str=? (Err text e) ssh-key-wrong-passphrase) (lit wrong) ()))
          (def sealed (ssh-key-file-sealed? path))
          (def id (match ((not sealed) (ssh-identity-read-file path ""))
                         ((null? ask) ())
                         (#t (ssh-identity-read-file path (ask)))))
          (if (null? id) (list () (ssh-pubkey-of-key-file path) ())
            (list id (ssh-identity-pubkey id) (ssh-identity-comment id))))))))

(def %missing (fn (_ path) (%say 2 (Str8 append path ": No such file or directory\n")) 255))

; A line ssh-keygen dies with: OpenSSH's log ends a line on standard
; error CR LF.
(def %fatal (fn (_ text) (%say 2 (Str8 append text "\r\n")) 255))

(def %wrong (fn (_ key) (eq? key (lit wrong))))

; -y: the public line of a private key file; a sealed one's passphrase
; -P's, or asked for.
(def %public
  (fn (_ file given)
    (def path (%file file "Enter file in which the key is"))
    (if (not (File exists? path)) (%missing path)
      (do (def key (%read-key path (fn (_) (if (null? given) (%secret (Str8 append "Enter passphrase for \"" path "\": ")) given))))
          (match
            ((%wrong key) (%fatal (Str8 append "Load key \"" path "\": " ssh-key-wrong-passphrase)))
            ((if (null? key) #t (null? (first key)))
              (%fatal (Str8 append "Load key \"" path "\": invalid format")))
            (#t (do (%say 1 (Str8 append (%public-line (List ref 1 key) (List ref 2 key)) "\n")) 0)))))))

; -l: a key's size, fingerprint, comment and type; under -v its randomart.
; Only the public half is read, so a sealed key asks for nothing: its
; comment is FILE.pub's, as OpenSSH's sshkey_load_public finds it, or
; none.
(def %fingerprint
  (fn (_ file art)
    (def path (%file file "Enter file in which the key is"))
    (if (not (File exists? path)) (%missing path)
      (do (def key (%read-key path ()))
          (if (if (null? key) #t (%wrong key))
            (do (%say 2 (Str8 append path " is not a key file.\n")) 255)
            (do (def line? (if (null? (first key)) (not (null? (List ref 2 key))) #f))
                (def beside (if line? () (%read-key (Str8 append path ".pub") ())))
                (def c (if (if (null? beside) #f (not (%wrong beside))) (List ref 2 beside) (List ref 2 key)))
                (def k (List ref 1 key))
                (%say 1 (Str8 append (%bits k) " " (%print k) " "
                                     (if (if (null? c) #t (= (Str8 length c) 0)) "no comment" c) " (" (ssh-pubkey-label k) ")\n"
                                     (if art (%art k) "")))
                0))))))

; -p: the key rewritten in OpenSSH's format under the new passphrase: the
; old one -P's or asked for when the key is sealed, the new one -N's or
; asked for twice, sealed over rounds of bcrypt-pbkdf unless it is empty.
(def %passphrase
  (fn (_ file old new rounds)
    (def path (%file file "Enter file in which the key is"))
    (if (not (File exists? path)) (%missing path)
      (do (def key (%read-key path (fn (_) (if (null? old) (%secret "Enter old passphrase: ") old))))
          (match
            ((%wrong key) (%fatal (Str8 append "Failed to load key " path ": " ssh-key-wrong-passphrase)))
            ((if (null? key) #t (null? (first key))) (%fatal (Str8 append "Load key \"" path "\": invalid format")))
            (#t
              (do (def c (List ref 2 key))
                  (%say 1 (Str8 append "Key has comment '" (if (null? c) "" c) "'\n"))
                  (def pass (if (not (null? new)) new
                              (do (def a (%secret "Enter new passphrase (empty for no passphrase): "))
                                  (if (str=? a (%secret "Enter same passphrase again: ")) a #f))))
                  (if (not pass)
                    (do (%say 1 "Pass phrases do not match.  Try again.\n") 1)
                    (if (%write path (ssh-identity-openssh-text (first key) c pass rounds) 384)
                      (do (%say 1 "Your identification has been saved with the new passphrase.\n") 0)
                      (do (%say 2 (Str8 append "Saving key \"" path "\" failed\n")) 255))))))))))

; -A: each host key a server reads by default made where it is missing,
; under a prefix directory when one is given: RSA's of 3072 bits,
; ECDSA's on P-256 and Ed25519's, named in the order made, as OpenSSH's
; ssh-keygen makes them.
(def %hosts
  (fn (_ prefix)
    (def node (List find (fn (_ p) (eq? (first p) (lit nodename))) (Sys uname)))
    (def comment (Str8 append "root@" (if (null? node) "" (rest node))))
    (def path (fn (_ name) (Str8 append (if (null? prefix) "" prefix) "/etc/ssh/ssh_host_" name "_key")))
    (def wanted (List filter (fn (_ t) (not (File exists? (path (first t)))))
                  (list (list "rsa" "RSA" 3072) (list "ecdsa" "ECDSA" 256) (list "ed25519" "ED25519" 256))))
    (unless (null? wanted)
      (do (%say 1 "ssh-keygen: generating new host keys:")
          (List for-each
            (fn (_ t)
              (%say 1 (Str8 append " " (List ref 1 t)))
              (unless (ssh-keygen-make (path (first t)) comment (first t) (List ref 2 t))
                (%say 2 (Str8 append "Could not save your private key in " (path (first t)) ": No such file or directory\n"))))
            wanted)
          (%say 1 " \n")))
    0))

(def %known-file (fn (_ file) (if (null? file) (Str8 append (Sys getenv "HOME") "/.ssh/known_hosts") file)))

; -F: the lines of known_hosts naming a host; 1 when there are none.
(def %find
  (fn (_ host file)
    (def found (ssh-known-find (%known-file file) host))
    (List for-each (fn (_ l) (%say 1 (Str8 append "# Host " host " found: line " (%num (first l)) " \n" (rest l) "\n"))) found)
    (if (null? found) 1 0)))

; -R: the lines naming a host taken out of known_hosts, its old text kept.
(def %remove
  (fn (_ host file)
    (def path (%known-file file))
    (if (not (File exists? path)) (%missing path)
      (do (def gone (ssh-known-remove! path host))
          (if (null? gone)
            (%say 2 (Str8 append "Host " host " not found in " path "\n"))
            (do (List for-each (fn (_ n) (%say 1 (Str8 append "# Host " host " found: line " (%num n) "\n"))) gone)
                (%say 1 (Str8 append path " updated.\nOriginal contents retained as " path ".old\n"))))
          0))))

; --- certificates: -s -----------------------------------------------------
;
; What OpenSSH's ssh-keygen -s does: each public key certified by a CA's
; key, written beside it as FILE-cert.pub (FILE's .pub taken off), the
; certificate a user's or, under -h, a host's, with -I's key id, -n's
; principals, -V's validity, -z's serial and -O's options.  Each refusal
; is OpenSSH's, in its words.

(def %die (fn (_ text) (Err raise 'value text ())))

; A run of decimal digits as a number, or ().
(def %int
  (fn (_ t)
    (def n (Str8 length t))
    (if (if (> n 0) (List all? (fn (_ i) (if (>= (str-byte-ref t i) #\0) (<= (str-byte-ref t i) #\9) #f)) (List range 0 n)) #f)
      (%cvt t (Type named INTEGER) 10)
      ())))

(def %prefix-ci?
  (fn (_ p s) (if (< (Str8 length s) (Str8 length p)) #f (str=? (Str8 downcase (Str8 sub 0 (Str8 length p) s)) p))))

(def %after (fn (_ n s) (Str8 sub n (- (Str8 length s) n) s)))

; A span of time as OpenSSH's convtime reads it: numbers each followed by
; s, m, h, d or w, the last one's unit seconds when it has none; () when
; it does not read.
(def %span
  (fn (_ t)
    (def n (Str8 length t))
    (def unit
      (fn (_ c)
        (def u (List find (fn (_ p) (List any? (fn (_ x) (= c x)) (first p)))
                 (list (pair (list #\s #\S) 1) (pair (list #\m #\M) 60) (pair (list #\h #\H) 3600)
                       (pair (list #\d #\D) 86400) (pair (list #\w #\W) 604800))))
        (if (null? u) () (rest u))))
    ((fn (self i num total)
       (match
         ((= i n) (if (null? num) (if (= n 0) () total) (+ total num)))
         ((if (>= (str-byte-ref t i) #\0) (<= (str-byte-ref t i) #\9) #f)
           (self (+ i 1) (+ (* (if (null? num) 0 num) 10) (- (char->int (str-byte-ref t i)) 48)) total))
         ((null? num) ())
         (#t ((fn (_ u) (if (null? u) () (self (+ i 1) () (+ total (* num u))))) (unit (str-byte-ref t i))))))
     0 () 0)))

; A time as OpenSSH's parse_absolute_time reads it: YYYYMMDD, YYYYMMDDHHMM
; or YYYYMMDDHHMMSS, in the local zone, or UTC with a Z after; () when it
; does not read.
(def %absolute
  (fn (_ t)
    (def len (Str8 length t))
    (def utc (if (> len 0) (= (str-byte-ref t (- len 1)) #\Z) #f))
    (def d (if utc (Str8 sub 0 (- len 1) t) t))
    (def n (Str8 length d))
    (def f (fn (_ at k) (if (< at n) (%int (Str8 sub at k d)) 0)))
    (if (if (List any? (fn (_ k) (= k n)) (list 8 12 14)) (not (null? (%int d))) #f)
      (do (def y (f 0 4)) (def mo (f 4 2)) (def da (f 6 2)) (def h (f 8 2)) (def mi (f 10 2)) (def s (f 12 2))
          (if (if (< mo 1) #t (if (> mo 12) #t (if (< da 1) #t (if (> da 31) #t (if (> h 23) #t (if (> mi 59) #t (> s 61)))))))
            ()
            (if utc
              (Date to-unix (list (pair (lit year) y) (pair (lit month) mo) (pair (lit day) da)
                                  (pair (lit hour) h) (pair (lit minute) mi) (pair (lit second) s)))
              (Sys local->unix y mo da h mi s))))
      ())))

; A time as YYYYMMDD[HHMM[SS]][Z] reads, as seconds since 1970, or ().
(def ssh-keygen-time (fn (_ t) (%absolute t)))

; A 0x hexadecimal time, or a raise in ssh-keygen's words.
(def %hex
  (fn (_ t)
    (def ds (List map (fn (_ i) ((fn (_ c) (match ((if (>= c #\0) (<= c #\9) #f) (- (char->int c) 48))
                                                  ((if (>= c #\a) (<= c #\f) #f) (- (char->int c) 87))
                                                  ((if (>= c #\A) (<= c #\F) #f) (- (char->int c) 55))
                                                  (#t ())))
                                 (str-byte-ref t i)))
              (List range 2 (Str8 length t))))
    (if (if (null? ds) #t (List any? null? ds)) (%die "Invalid certificate time: not a number")
      (List fold (fn (_ acc d) (+ (* acc 16) d)) 0 ds))))

; -V's validity as (FROM . TO), unix seconds, TO -1 for forever; or a
; raise in ssh-keygen's words.
(def %validity
  (fn (_ spec now)
    (def len (Str8 length spec))
    (def colon (Str8 index-of ":" spec))
    (def rel
      (fn (_ t)
        (def sp (%span (%after 1 t)))
        (def neg (= (str-byte-ref t 0) #\-))
        (match ((null? sp) (%die (Str8 append "Invalid relative certificate time " t)))
               ((if neg (> sp now) #f) (%die (Str8 append "Certificate time " t " cannot be represented")))
               (#t (if neg (- now sp) (+ now sp))))))
    (def side
      (fn (_ t word fixed what)
        (match ((if (= (str-byte-ref t 0) #\-) #t (= (str-byte-ref t 0) #\+)) (rel t))
               ((str=? t word) fixed)
               ((if (> (Str8 length t) 1) (str=? (Str8 sub 0 2 t) "0x") #f) (%hex t))
               (#t ((fn (_ v) (if (null? v) (%die (Str8 append "Invalid " what " time \"" t "\"")) v)) (%absolute t))))))
    (match
      ; +SPAN alone: from a minute back, on the minute, to SPAN on
      ((if (> len 0) (if (= (str-byte-ref spec 0) #\+) (null? colon) #f) #f)
        ((fn (_ sp) (if (null? sp) (%die (Str8 append "Invalid relative certificate life " spec))
                      (pair (- (- now 59) (% (- now 59) 60)) (+ now sp))))
         (%span (%after 1 spec))))
      ((if (null? colon) #t (if (= colon 0) #t (= colon (- len 1))))
        (%die (Str8 append "Invalid certificate life specification " spec)))
      (#t (do (def from (side (Str8 sub 0 colon spec) "always" 0 "from"))
              (def to (side (%after (+ colon 1) spec) "forever" -1 "to"))
              (when (if (= from -1) #t (if (= to -1) #f (<= to from))) (%die "Empty certificate validity interval"))
              (pair from to))))))

(def %pad
  (fn (_ n w) ((fn (_ s) (Str8 append (Str8 join "" (List map (fn (_ i) "0") (List range 0 (- w (Str8 length s))))) s)) (%num n))))

; A time as OpenSSH's format_absolute_time spells it, in the local zone.
(def %local-time
  (fn (_ secs)
    (def d (Date local secs))
    (def g (fn (_ k) (rest (List find (fn (_ p) (eq? (first p) k)) d))))
    (Str8 append (%pad (g (lit year)) 4) "-" (%pad (g (lit month)) 2) "-" (%pad (g (lit day)) 2) "T"
                 (%pad (g (lit hour)) 2) ":" (%pad (g (lit minute)) 2) ":" (%pad (g (lit second)) 2))))

; A validity as ssh-keygen tells it: forever, before, after, or from and to.
(def %valid-words
  (fn (_ v)
    (match ((if (= (first v) 0) (= (rest v) -1) #f) "forever")
           ((= (first v) 0) (Str8 append "before " (%local-time (rest v))))
           ((= (rest v) -1) (Str8 append "after " (%local-time (first v))))
           (#t (Str8 append "from " (%local-time (first v)) " to " (%local-time (rest v)))))))

; The options a certificate carries, -O's applied in order to the flags it
; starts with -- each permit- for a user's, none for a host's -- as
; (CRITICAL EXTENSIONS), each ((NAME . VALUE) ...) ordered by name, VALUE
; () for a flag; or a raise in ssh-keygen's words.
(def %cert-options
  (fn (_ options host)
    (def toggles (list "x11-forwarding" "agent-forwarding" "port-forwarding" "pty" "user-rc"))
    (def full (fn (_ t) (if (str=? t "x11-forwarding") "permit-X11-forwarding" (Str8 append "permit-" t))))
    (def without (fn (_ fs f) (List filter (fn (_ x) (not (str=? x f))) fs)))
    (def with (fn (_ fs f) (List append (without fs f) (list f))))
    (def state
      (List fold
        (fn (_ st opt)
          (def fs (first st)) (def force (List ref 1 st)) (def source (List ref 2 st)) (def custom (List ref 3 st))
          (def lo (Str8 downcase opt))
          (def toggle (List find (fn (_ t) (if (str=? lo (Str8 append "no-" t)) #t (str=? lo (Str8 append "permit-" t)))) toggles))
          (match
            ((str=? lo "clear") (list () force source custom))
            ((not (null? toggle)) (list (if (%prefix-ci? "no-" lo) (without fs (full toggle)) (with fs (full toggle))) force source custom))
            ((str=? lo "touch-required") (list (without fs "no-touch-required") force source custom))
            ((str=? lo "no-touch-required") (list (with fs "no-touch-required") force source custom))
            ((str=? lo "no-verify-required") (list (without fs "verify-required") force source custom))
            ((str=? lo "verify-required") (list (with fs "verify-required") force source custom))
            ((%prefix-ci? "force-command=" opt)
              (do (def v (%after 14 opt))
                  (when (= (Str8 length v) 0) (%die "Empty force-command option"))
                  (unless (null? force) (%die "force-command already specified"))
                  (list fs v source custom)))
            ((%prefix-ci? "source-address=" opt)
              (do (def v (%after 15 opt))
                  (when (= (Str8 length v) 0) (%die "Empty source-address option"))
                  (unless (null? source) (%die "source-address already specified"))
                  (unless (pair? (ssh-config-cidrs v)) (%die "Invalid source-address list"))
                  (list fs force v custom)))
            ((if (%prefix-ci? "extension:" opt) #t (%prefix-ci? "critical:" opt))
              (do (def crit (%prefix-ci? "critical:" opt))
                  (def body (%after (if crit 9 10) opt))
                  (def eq (Str8 index-of "=" body))
                  (def e (if (null? eq) (pair body ()) (pair (Str8 sub 0 eq body) (%after (+ eq 1) body))))
                  (list fs force source (List append custom (list (pair crit e))))))
            (#t (%die (Str8 append "Unsupported certificate option \"" opt "\"")))))
        (list (if host () (List map full toggles)) () () ())
        options))
    (def fs (first state)) (def force (List ref 1 state)) (def source (List ref 2 state)) (def custom (List ref 3 state))
    (def before?
      (fn (_ a b)
        (if (str=? (first a) (first b))
          (if (null? (rest a)) (not (null? (rest b))) (if (null? (rest b)) #f (Str8 <? (rest a) (rest b))))
          (Str8 <? (first a) (first b)))))
    (def flag? (fn (_ f) (List any? (fn (_ x) (str=? x f)) fs)))
    (list (List sort before?
            (List append (if (null? force) () (list (pair "force-command" force)))
                         (if (null? source) () (list (pair "source-address" source)))
                         (if (flag? "verify-required") (list (pair "verify-required" ())) ())
                         (List map rest (List filter first custom))))
          (List sort before?
            (List append (List map (fn (_ f) (pair f ())) (List filter (fn (_ f) (not (str=? f "verify-required"))) fs))
                         (List map rest (List filter (fn (_ c) (not (first c))) custom)))))))

; A public key file's key and comment, as ssh-keygen loads it: the file,
; or else FILE.pub; or a raise in its words.
(def %public-of
  (fn (_ path)
    (def try (fn (_ p) ((fn (_ k) (if (if (pair? k) (null? (first k)) #f) k ())) (%read-key p ()))))
    (def k ((fn (_ k) (if (null? k) (try (Str8 append path ".pub")) k)) (try path)))
    (if (null? k)
      (%die (Str8 append "load pubkey \"" path "\": " (if (File exists? path) "invalid format" "No such file or directory")))
      k)))

; -s: the certificates made, as above; a sealed CA key opened with -P's
; passphrase or the one asked for.  The exit status.
(def %certify
  (fn (_ ca-path id host principals validity serial options pass quiet files)
    (guard (e (%fatal (e msg)))
      (def times (if (null? validity) (pair 0 -1) (%validity validity (Sys now))))
      (def autoinc (if (null? serial) #f (if (> (Str8 length serial) 0) (= (str-byte-ref serial 0) #\+) #f)))
      (def first-serial
        (if (null? serial) 0
          ((fn (_ t) ((fn (_ n) (if (null? n) (%die (Str8 append "Invalid serial number \"" t "\"")) n)) (%int t)))
           (if autoinc (%after 1 serial) serial))))
      (if (null? files)
        (do (%say 2 "Too few arguments.\r\n") 1)
        (do (when (null? id) (%die "Must specify key id (-I) when certifying"))
            (when (null? principals) (%say 2 "Warning: certificate will contain no principals (-n)\r\n"))
            (def opts (%cert-options options host))
            (def names (if (null? principals) () (Str8 split "," principals)))
            (when (List any? (fn (_ p) (= (Str8 length p) 0)) names) (%die "Empty principal name"))
            (def ca (%read-key ca-path (fn (_) (if (null? pass) (%secret "Enter passphrase: ") pass))))
            (match
              ((%wrong ca) (%die (Str8 append "Load key \"" ca-path "\": " ssh-key-wrong-passphrase)))
              ((if (null? ca) #t (null? (first ca)))
                (%die (Str8 append "Load key \"" ca-path "\": " (if (File exists? ca-path) "invalid format" "No such file or directory")))))
            (List fold
              (fn (_ n path)
                (def pub (%public-of path))
                (def key (List ref 1 pub))
                (when (ssh-pubkey-cert? key)
                  (%die (Str8 append "do_ca_sign: key \"" path "\" type " (ssh-pubkey-label key) " cannot be certified")))
                (def cert (ssh-pubkey-certify key (first ca) n (if host 2 1) id names (first times) (rest times)
                            (first opts) (List ref 1 opts) (ssh-random 32)))
                (def base (if (if (> (Str8 length path) 4) (str=? (%after (- (Str8 length path) 4) path) ".pub") #f)
                            (Str8 sub 0 (- (Str8 length path) 4) path) path))
                (def out (Str8 append base "-cert.pub"))
                (unless (%write out (Str8 append (ssh-pubkey-type cert) " " (ssh-pubkey-base64 cert) " " (List ref 2 pub) "\n") 420)
                  (%die (Str8 append "Unable to save public key to " out)))
                (unless quiet
                  (%say 2 (Str8 append "Signed " (if host "host" "user") " key " out ": id \"" id "\" serial " (%num n)
                                       (if (null? principals) "" (Str8 append " for " principals))
                                       " valid " (%valid-words times) "\r\n")))
                (if autoinc (+ n 1) n))
              first-serial files)
            0)))))

; --- key revocation lists: -k, -Q ------------------------------------------
;
; What OpenSSH's ssh-keygen does with a KRL: -k writes one -- -u adds to
; the one there -- from files of keys and of its KRL specification's
; lines, -s naming the CA serials and key ids are revoked under ("none"
; for any CA), -z its version and -C its comment; -Q checks keys against
; one, and -l prints it first as a specification.  Each refusal is
; OpenSSH's, in its words.

(def %load-krl
  (fn (_ path)
    (def f (ssh-krl-file path))
    (if (str? f) (%die (Str8 append "Unable to load KRL " path ": " f))
      ((fn (_ k)
         (if (not (str? k)) k
           (do ((fn (_ w) (unless (null? w) (%say 2 (Str8 append w "\r\n")))) (ssh-krl-why (first f) (rest f)))
               (%die (Str8 append "Invalid KRL file " path ": " k)))))
       (ssh-krl-read (first f) (rest f))))))

(def %code (fn (_ t i) (char->int (str-byte-ref t i))))
(def %blank? (fn (_ c) (if (= c 32) #t (= c 9))))

(def %skip-blank
  (fn (_ t) ((fn (self i) (if (if (< i (Str8 length t)) (%blank? (%code t i)) #f) (self (+ i 1)) (%after i t))) 0)))

(def %words-of
  (fn (_ t)
    (List filter (fn (_ w) (> (Str8 length w) 0))
      (List fold (fn (_ acc w) (List append acc (Str8 split "\t" w))) () (Str8 split " " t)))))

; A specification line as update_krl_from_file trims it: blanks off both
; ends, and a comment -- a # that starts the line or follows a blank --
; taken off.
(def %spec-line
  (fn (_ line)
    (def t (%skip-blank line))
    (def n (Str8 length t))
    ((fn (self i r)
       (match
         ((= i n) (if (null? r) t (Str8 sub 0 r t)))
         ((if (= (%code t i) 35) (if (= i 0) #t (not (null? r))) #f) (Str8 sub 0 (if (null? r) i r) t))
         ((if (%blank? (%code t i)) #t (= (%code t i) 13)) (self (+ i 1) (if (null? r) i r)))
         (#t (self (+ i 1) ()))))
     0 ())))

; strtoull's number at the start of t, base 0 -- 0x hexadecimal, a
; leading 0 octal, else decimal -- as (VALUE . END), END where the digits
; stopped.
(def %strtoull
  (fn (_ t)
    (def n (Str8 length t))
    (def digit
      (fn (_ c base)
        (def v (match ((if (>= c 48) (<= c 57) #f) (- c 48)) ((if (>= c 97) (<= c 102) #f) (- c 87))
                      ((if (>= c 65) (<= c 70) #f) (- c 55)) (#t 99)))
        (if (< v base) v ())))
    (def hex? (if (> n 2) (if (= (%code t 0) 48) (if (if (= (%code t 1) 120) #t (= (%code t 1) 88)) (not (null? (digit (%code t 2) 16))) #f) #f) #f))
    (def base (if hex? 16 (if (if (> n 0) (= (%code t 0) 48) #f) 8 10)))
    ((fn (self i v)
       ((fn (_ d) (if (null? d) (pair v i) (self (+ i 1) (+ (* v base) d)))) (if (< i n) (digit (%code t i) base) ())))
     (if hex? 2 0) 0)))

; serial: N or N-M under the CA.
(def %serial-line
  (fn (_ krl ca cp at)
    (def bad (fn (_ t) (%die (Str8 append at "invalid serial \"" t "\""))))
    (def n (Str8 length cp))
    (def a (%strtoull cp))
    (when (if (= n 0) #t (if (< (rest a) n) (not (= (%code cp (rest a)) 45)) #f)) (bad cp))
    (def hi
      (if (= (rest a) n) (first a)
        (do (def t (%after (+ (rest a) 1) cp))
            (def b (%strtoull t))
            (when (if (= (Str8 length t) 0) #t (< (rest b) (Str8 length t))) (bad t))
            (unless (< (first a) (first b))
              (%die (Str8 append at "invalid serial range " (%num (first a)) ":" (%num (first b)))))
            (first b))))
    (when (= (first a) 0) (%die "update_krl_from_file: revoke serial failed"))
    (ssh-krl-revoke-serials krl ca (first a) hi)))

; hash: SHA256:BASE64, a fingerprint as ssh-keygen -l prints it.
(def %hash-line
  (fn (_ cp at)
    (unless (if (>= (Str8 length cp) 7) (str=? (Str8 sub 0 7 cp) "SHA256:") #f) (%die (Str8 append at "unsupported hash algorithm")))
    (def b64 (%after 7 cp))
    (def bs (guard (e (lit bad)) (Base64 decode-bytes (Str8 append b64 (Str8 repeat (& (- 4 (& (Str8 length b64) 3)) 3) "=")))))
    (when (eq? bs (lit bad)) (%die (Str8 append at "decode hash failed: invalid format")))
    (unless (= (List length bs) 32) (%die "update_krl_from_file: revoke key failed: invalid format"))
    (Hex encode-bytes bs)))

; A file of keys or specification lines added to the KRL, as
; update_krl_from_file adds it: serial: and id: under the CA, hash:, and
; a key -- after key:, sha1: or sha256:, or alone -- revoked whole, by
; its hash, or as -k revokes a key it is given.
(def %krl-file
  (fn (_ krl path ca)
    (def text (guard (e ()) (File read-all path)))
    (when (null? text)
      (%die (Str8 append "fopen " path ": " (if (File exists? path) "Permission denied" "No such file or directory"))))
    (def lines (Str8 split "\n" text))
    (def need-ca
      (fn (_ what) (when (null? ca) (%die (Str8 append "revoking certificates by " what " requires specification of a CA key")))))
    (List fold
      (fn (_ k i)
        (def cp (%spec-line (List ref i lines)))
        (def at (Str8 append path ":" (%num (+ i 1)) ": "))
        (def after (fn (_ n) (%skip-blank (%after n cp))))
        (match
          ((= (Str8 length cp) 0) k)
          ((%prefix-ci? "serial:" cp) (do (need-ca "serial number") (%serial-line k ca (after 7) at)))
          ((%prefix-ci? "id:" cp) (do (need-ca "key ID") (ssh-krl-revoke-id k ca (after 3))))
          ((%prefix-ci? "hash:" cp) (ssh-krl-revoke-hash k 6 (%hash-line (after 5) at)))
          (#t
            (do (def how (match ((%prefix-ci? "key:" cp) (pair 4 4)) ((%prefix-ci? "sha1:" cp) (pair 5 5))
                                ((%prefix-ci? "sha256:" cp) (pair 6 7)) (#t (pair 0 0))))
                (def ws (%words-of (after (rest how))))
                (def key (if (< (List length ws) 2) () (ssh-pubkey-of-line (first ws) (List ref 1 ws))))
                (when (null? key) (%die (Str8 append at "invalid key: invalid format")))
                (match ((= (first how) 4) (ssh-krl-revoke-hash k 4 (ssh-krl-hex key)))
                       ((= (first how) 5) (ssh-krl-revoke-hash k 5 (ssh-krl-sha1 key)))
                       ((= (first how) 6) (ssh-krl-revoke-hash k 6 (ssh-krl-sha256 key)))
                       (#t (ssh-krl-revoke-key k key)))))))
      krl (List range 0 (List length lines)))))

; bytes (BUF . LEN) written to path, made or truncated, mode 0644.
(def %write-bytes
  (fn (_ path r)
    (def fd (guard (e -1) (File open path (list (lit wronly) (lit creat) (lit trunc)) 420)))
    (if (< fd 0) #f
      (do (def n (File write fd (first r) (rest r)))
          (File close fd)
          (= n (rest r))))))

; -k: the KRL written, as above; the exit status.
(def %gen-krl
  (fn (_ out update ca-path version comment quiet files)
    (guard (e (%fatal (e msg)))
      (when (null? out) (%die "KRL generation requires an output file"))
      (when (if update (not (File exists? out)) #f) (%die (Str8 append "KRL \"" out "\" does not exist")))
      (def v (if (null? version) 0
               ((fn (_ t) ((fn (_ n) (if (null? n) (%die (Str8 append "Invalid serial number \"" t "\"")) n)) (%int t)))
                (if (if (> (Str8 length version) 0) (= (%code version 0) 43) #f) (%after 1 version) version))))
      (def ca
        (match
          ((null? ca-path) ())
          ((str=? (Str8 downcase ca-path) "none") "")
          (#t (do (def k ((fn (_ k) (if (if (pair? k) (not (%wrong k)) #f) k (%read-key (Str8 append ca-path ".pub") ()))) (%read-key ca-path ())))
                  (when (if (null? k) #t (%wrong k))
                    (%die (Str8 append "Cannot load CA public key " ca-path ": "
                                       (if (File exists? ca-path) "invalid format" "No such file or directory"))))
                  (when (ssh-pubkey-cert? (List ref 1 k)) (%die (Str8 append ca-path " is a certificate and cannot be used as a CA key")))
                  (ssh-krl-hex (List ref 1 k))))))
      (def base (if update (%load-krl out) (ssh-krl-new)))
      (def k1 (if (= v 0) base (List append (list v) (rest base))))
      (def k2 (if (null? comment) k1 (List append (list (first k1) (List ref 1 k1) comment) (List drop 3 k1))))
      (def krl (List fold (fn (_ k f) (%krl-file k f ca)) k2 files))
      (unless (%write-bytes out (ssh-krl-bytes krl (Sys now))) (%die (Str8 append "write " out ": Permission denied")))
      ; what -k says of each file, held as OpenSSH's buffered standard output
      ; holds it: lost when a refusal ends the run
      (unless quiet (List for-each (fn (_ f) (%say 1 (Str8 append "Revoking from " f "\n"))) files))
      0)))

; A time as krl.c's format_timestamp spells it: YYYYMMDDTHHMMSS, local.
(def %stamp
  (fn (_ secs)
    (def d (Date local secs))
    (def g (fn (_ k) (rest (List find (fn (_ p) (eq? (first p) k)) d))))
    (Str8 append (%pad (g (lit year)) 4) (%pad (g (lit month)) 2) (%pad (g (lit day)) 2) "T"
                 (%pad (g (lit hour)) 2) (%pad (g (lit minute)) 2) (%pad (g (lit second)) 2))))

; A KRL as krl_dump prints it: in its specification's words where there
; are some.
(def %krl-dump
  (fn (_ krl)
    (def name (fn (_ r) (ssh-get-text (ssh-in (first r) 0 (rest r)))))
    (def fp (fn (_ r) (ssh-blob-fingerprint (list (first r) 0 (rest r)))))
    (Str8 join ""
      (List append
        (list "# KRL version " (%num (first krl)) "\n# Generated at " (%stamp (List ref 1 krl)) "\n"
              (if (= (Str8 length (List ref 2 krl)) 0) "" (Str8 append "# Comment: " (List ref 2 krl) "\n")) "\n")
        (List map (fn (_ h) ((fn (_ r) (Str8 append "hash: " (fp r) " # " (name r) "\n")) (ssh-krl-unhex h))) (List ref 4 krl))
        (List map (fn (_ h) (Str8 append "hash: SHA256:" h "\n")) (List ref 6 krl))
        (List map (fn (_ h) (Str8 append "# hash SHA1:" h "\n")) (List ref 5 krl))
        (List map
          (fn (_ c)
            (Str8 append "\n"
              (if (str=? (first c) "") "# Wildcard CA\n"
                ((fn (_ r) (Str8 append "# CA key " (name r) " " (fp r) "\n")) (ssh-krl-unhex (first c))))
              (Str8 join "" (List map (fn (_ s) (Str8 append "serial: " (%num (first s)) (if (= (first s) (rest s)) "" (Str8 append "-" (%num (rest s)))) "\n"))
                              (List ref 1 c)))
              (Str8 join "" (List map (fn (_ i) (Str8 append "id: " i "\n")) (List ref 2 c)))))
          (List ref 3 krl))))))

(def %krl-say
  (fn (_ krl key path comment)
    (def revoked (ssh-krl-revokes? krl key))
    (%say 1 (Str8 append path (if (= (Str8 length comment) 0) "" (Str8 append " (" comment ")")) ": " (if revoked "REVOKED" "ok") "\n"))
    revoked))

; Each key a file lists checked, as check_krl_file checks them: (KEYS .
; REVOKED), KEYS 0 when the file does not open or lists none -- a private
; key's first line ends the reading.  A line not a key is fatal.
(def %krl-keys
  (fn (_ krl path)
    (def text (guard (e ()) (File read-all path)))
    (if (null? text) (pair 0 #f)
      ((fn (self ls i n revoked)
         (if (null? ls) (pair n revoked)
           (do (def t ((fn (_ t) (first (Str8 split "\r" t))) (%skip-blank (first ls))))
               (match
                 ((if (= (Str8 length t) 0) #t (= (%code t 0) 35)) (self (rest ls) (+ i 1) n revoked))
                 ((if (= n 0) (if (>= (Str8 length t) 10) (str=? (Str8 sub 0 10 t) "-----BEGIN") #f) #f) (pair n revoked))
                 (#t (do (def ws (%words-of t))
                         (def key (if (< (List length ws) 2) () (ssh-pubkey-of-line (first ws) (List ref 1 ws))))
                         (when (null? key) (%die (Str8 append path ":" (%num i) ": invalid key")))
                         (def c (Str8 join " " (List drop 2 ws)))
                         (def r (%krl-say krl key path (if (= (Str8 length c) 0) path c)))
                         (self (rest ls) (+ i 1) (+ n 1) (if revoked #t r))))))))
       (Str8 split "\n" text) 1 0 #f))))

; -Q: each file's keys checked against the KRL; FILE.pub's when it lists
; none, or the public half of the private key it holds.  1 when any is
; revoked.
(def %check-krl
  (fn (_ path dump files)
    (guard (e (%fatal (e msg)))
      (when (null? path) (%die "KRL checking requires an input file"))
      (def krl (%load-krl path))
      (when dump (%say 1 (%krl-dump krl)))
      (if (List fold
            (fn (_ any f)
              (def a (%krl-keys krl f))
              (def b (if (> (first a) 0) a (%krl-keys krl (Str8 append f ".pub"))))
              (def r
                (if (> (first b) 0) (rest b)
                  ((fn (_ k)
                     (when (if (null? k) #t (%wrong k))
                       (%die (Str8 append "Cannot load public key " f ": " (if (File exists? f) "invalid format" "No such file or directory"))))
                     (%krl-say krl (List ref 1 k) f ""))
                   (%read-key f ()))))
              (if any #t r))
            #f files)
        1 0))))

; The key tool's plan done; the exit status.
(def ssh-keygen-main
  (fn (_ what)
    (def a (fn (_ i) (List ref i what)))
    (match
      ((eq? (first what) (lit generate)) (%generate (a 1) (a 2) (a 3) (a 4) (a 5) (a 6) (a 7)))
      ((eq? (first what) (lit public)) (%public (a 1) (a 2)))
      ((eq? (first what) (lit fingerprint)) (%fingerprint (a 1) (a 2)))
      ((eq? (first what) (lit passphrase)) (%passphrase (a 1) (a 2) (a 3) (a 4)))
      ((eq? (first what) (lit hosts)) (%hosts (a 1)))
      ((eq? (first what) (lit certify)) (%certify (a 1) (a 2) (a 3) (a 4) (a 5) (a 6) (a 7) (a 8) (a 9) (a 10)))
      ((eq? (first what) (lit krl)) (%gen-krl (a 1) (a 2) (a 3) (a 4) (a 5) (a 6) (a 7)))
      ((eq? (first what) (lit check-krl)) (%check-krl (a 1) (a 2) (a 3)))
      ((eq? (first what) (lit find)) (%find (a 1) (a 2)))
      (#t (%remove (a 1) (a 2))))))

(provide ssh/keygen ssh-keygen-main ssh-keygen-time ssh-keygen-make ssh-key-public-line ssh-key-fingerprint ssh-key-randomart
  ssh-blob-fingerprint ssh-blob-randomart
  ssh-key-openssh-text ssh-identity-openssh-text ssh-identity-make)
