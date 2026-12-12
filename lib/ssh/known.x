; # x-ssh -- SSH on x-lang
;
; ## lib/ssh/known.x -- known_hosts
;
; @author [Jon Ruttan](jonruttan@gmail.com)
; @copyright 2026 Jon Ruttan
; @license MIT No Attribution (MIT-0)
;
; OpenSSH's known_hosts: a line a host, `NAMES TYPE KEY`, NAMES a comma
; list, a name `host` for port 22 and `[host]:port` for any other, KEY the
; key's blob in base64.  A server's key is looked up by its name and its
; type in each file the configuration names: the same key is known,
; another is a changed key -- refused, since that is what a man in the
; middle looks like -- and none is an unknown host, recorded in the
; first file when the policy accepts it.  A host certificate is checked
; against the CA keys `@cert-authority` lines name for the host, their
; host patterns matched as OpenSSH matches them; a key an `@revoked` line
; names for the host is refused, and so is a certificate of it or by it;
; so is one a revoked-keys file names, a KRL or a list of keys.
; Blank lines, comments and
; other @-markers are passed over; hashed names (`|1|...`) match nothing, so a
; host known only by its hash is unknown here.

(module ssh/known)

(import x/sys/file)
(import x/sys/posix)
(import x/codec/base64)
(import ssh/pubkey ssh-pubkey-type ssh-pubkey-base64 ssh-pubkey-cert? ssh-pubkey-cert ssh-pubkey-plain ssh-pubkey-of-line)
(import ssh/config ssh-config-patterns?)
(import ssh/krl ssh-krl-file ssh-krl? ssh-krl-read ssh-krl-why ssh-krl-revokes?)

(import x/core/doors str-byte-ref char->int str-byte-len)

; A host's name in the file, by its port.
(def ssh-known-name
  (fn (_ host port)
    (if (= port 22) host
      (Str8 append "[" host "]:" ((prim-ref (lit convert) (lit to)) port (Type named STRING) 10)))))

; A line's words, split on spaces and tabs.
(def %words
  (fn (_ line)
    (List filter (fn (_ w) (> (Str8 length w) 0))
      (Str8 split " " (Str8 join " " (Str8 split "\t" line))))))

; The file's lines, numbered from 1: ((NO . TEXT) ...); () when it cannot
; be read.  A file may be (LABEL . TEXT), lines given rather than read,
; as KnownHostsCommand's output is.
(def %lines
  (fn (_ path)
    (def text (if (pair? path) (rest path) (guard (e ()) (File read-all path))))
    (if (null? text) ()
      ((fn (self ls no acc) (if (null? ls) (List reverse acc) (self (rest ls) (+ no 1) (pair (pair no (first ls)) acc))))
       (Str8 split "\n" text) 1 ()))))

; Whether a line is an entry naming name: (TYPE KEY64), or ().
(def %entry
  (fn (_ text name)
    (def ws (%words text))
    (if (if (< (List length ws) 3) #t
          (if (str=? (Str8 sub 0 1 (first ws)) "#") #t (str=? (Str8 sub 0 1 (first ws)) "@")))
      ()
      (if (List any? (fn (_ n) (str=? n name)) (Str8 split "," (first ws)))
        (list (List ref 1 ws) (List ref 2 ws))
        ()))))

; The lines of a file naming name: ((NO . TEXT) ...).
(def ssh-known-find
  (fn (_ path name)
    (List filter (fn (_ l) (not (null? (%entry (rest l) name)))) (%lines path))))

; What the files say of a server's key: (known), (changed FILE NO), the
; first entry of its type holding another key, or (unknown).
(def ssh-known-check
  (fn (_ files name key)
    (def type (ssh-pubkey-type key))
    (def want (ssh-pubkey-base64 key))
    (def seen
      (List flat-map
        (fn (_ f)
          (List flat-map
            (fn (_ l)
              (def e (%entry (rest l) name))
              (if (if (null? e) #t (not (str=? (first e) type))) () (list (list (List ref 1 e) (if (pair? f) (first f) f) (first l)))))
            (%lines f)))
        files))
    (match
      ((null? seen) (list (lit unknown)))
      ((List any? (fn (_ s) (str=? (first s) want)) seen) (list (lit known)))
      (#t (list (lit changed) (List ref 1 (first seen)) (List ref 2 (first seen)))))))

; The key types the files know a name by, in the order they are met.
(def ssh-known-types
  (fn (_ files name)
    (List fold (fn (_ acc t) (if (List any? (fn (_ u) (str=? u t)) acc) acc (List append acc (list t)))) ()
      (List flat-map (fn (_ f) (List flat-map (fn (_ l) ((fn (_ e) (if (null? e) () (list (first e)))) (%entry (rest l) name))) (%lines f)))
        files))))


; The CA keys `@cert-authority PATTERNS TYPE KEY` lines vouch for a name
; by: ((TYPE KEY64 FILE NO) ...), PATTERNS a comma list matched as
; OpenSSH matches a host, case aside, `*` and `?` wild and `!` negating.
(def ssh-known-cas
  (fn (_ files name)
    (List flat-map
      (fn (_ f)
        (List flat-map
          (fn (_ l)
            (def ws (%words (rest l)))
            (if (if (< (List length ws) 4) #t (not (str=? (first ws) "@cert-authority"))) ()
              (if (ssh-config-patterns? (Str8 split "," (List ref 1 ws)) name)
                (list (list (List ref 2 ws) (List ref 3 ws) (if (pair? f) (first f) f) (first l)))
                ())))
          (%lines f)))
      files)))

; The @cert-authority line vouching for name by a CA key: (FILE NO), or ().
(def ssh-known-ca
  (fn (_ files name ca)
    (def type (ssh-pubkey-type ca))
    (def want (ssh-pubkey-base64 ca))
    ((fn (_ e) (if (null? e) () (List drop 2 e)))
     (List find (fn (_ e) (if (str=? (first e) type) (str=? (List ref 1 e) want) #f)) (ssh-known-cas files name)))))

; The `@revoked PATTERNS TYPE KEY` line naming a key for one of names, as
; OpenSSH's check_key_not_revoked finds it -- the key itself, or for a
; certificate its plain key or the CA that signed it: (FILE NO), or ().
(def ssh-known-revoked
  (fn (_ files names key)
    (def keys (if (ssh-pubkey-cert? key) (list (ssh-pubkey-plain key) (List ref 8 (ssh-pubkey-cert key))) (list key)))
    (def wants (List map (fn (_ k) (pair (ssh-pubkey-type k) (ssh-pubkey-base64 k))) keys))
    ((fn (self fs)
       (if (null? fs) ()
         (do (def f (first fs))
             (def hit
               (List find
                 (fn (_ l)
                   (def ws (%words (rest l)))
                   (if (if (< (List length ws) 4) #t (not (str=? (first ws) "@revoked"))) #f
                     (if (List any? (fn (_ n) (ssh-config-patterns? (Str8 split "," (List ref 1 ws)) n)) names)
                       (List any? (fn (_ w) (if (str=? (first w) (List ref 2 ws)) (str=? (rest w) (List ref 3 ws)) #f)) wants)
                       #f)))
                 (%lines f)))
             (if (null? hit) (self (rest fs)) (list (if (pair? f) (first f) f) (first hit))))))
     files)))

; Whether a revoked-keys file, RevokedKeys' or RevokedHostKeys', names a
; key, as OpenSSH's sshkey_check_revoked reads one: a KRL, as ssh-keygen
; -k writes it, checked as ssh/krl checks a key; else a file of keys a
; line each, a line holding the key, or for a certificate its plain key
; or its CA.  #t when the file revokes the key; #f when it does not; or
; the reason the file does not read, in OpenSSH's words -- a key
; refused, since its revocation cannot be told.
(def %key-types (list "ssh-ed25519" "ssh-rsa" "ecdsa-sha2-nistp256" "ecdsa-sha2-nistp384" "ecdsa-sha2-nistp521"))
(def ssh-revoked-by
  (fn (_ path key)
    (def bytes (ssh-krl-file path))
    (def keys (if (ssh-pubkey-cert? key) (list (ssh-pubkey-plain key) (List ref 8 (ssh-pubkey-cert key))) (list key)))
    (def wants (List map (fn (_ k) (pair (ssh-pubkey-type k) (ssh-pubkey-base64 k))) keys))
    (match
      ((str? bytes) bytes)
      ((ssh-krl? (first bytes) (rest bytes))
        ((fn (_ k) (if (str? k) k (ssh-krl-revokes? k key))) (ssh-krl-read (first bytes) (rest bytes))))
      (#t
        ((fn (self ls)
           (if (null? ls) #f
             (do (def ws (%words (first ls)))
                 (match
                   ((null? ws) (self (rest ls)))
                   ((str=? (Str8 sub 0 1 (first ws)) "#") (self (rest ls)))
                   ; a certificate's line names no key of its own here
                   ((not (null? (Str8 index-of "-cert-v01@openssh.com" (first ws)))) (self (rest ls)))
                   ((if (< (List length ws) 2) #t
                      (if (List any? (fn (_ t) (str=? t (first ws))) %key-types) (null? (ssh-pubkey-of-line (first ws) (List ref 1 ws))) #t))
                     "invalid format")
                   ((List any? (fn (_ w) (if (str=? (first w) (first ws)) (str=? (rest w) (List ref 1 ws)) #f)) wants) #t)
                   (#t (self (rest ls)))))))
         (Str8 split "\n" (guard (e "") (File read-all path))))))))

; The line OpenSSH logs of a revoked-keys file that is a KRL and does
; not read, before the error it gives: krl.c's, or ().
(def ssh-revoked-why
  (fn (_ path)
    ((fn (_ b) (if (str? b) () (if (ssh-krl? (first b) (rest b)) (ssh-krl-why (first b) (rest b)) ()))) (ssh-krl-file path))))

; The key recorded for the name in path, its directory made if missing.
(def ssh-known-add!
  (fn (_ path name key)
    (def slash ((fn (self i) (if (< i 0) () (if (= (str-byte-ref path i) #\/) i (self (- i 1))))) (- (Str8 length path) 1)))
    (def dir (if (if (null? slash) #t (= slash 0)) () (Str8 sub 0 slash path)))
    (unless (if (null? dir) #t (File exists? dir)) (File mkdir dir 448))
    (def line (Str8 append name " " (ssh-pubkey-type key) " " (ssh-pubkey-base64 key) "\n"))
    (def fd (File open path (list (lit wronly) (lit creat) (lit append)) 420))
    (when (< fd 0) (Err raise 'io (Str8 append "cannot write " path) ()))
    (File write fd line (str-byte-len line))
    (File close fd)))

; The lines naming name taken out of path, its old text kept as
; path.old; answers the numbers of the lines taken.
(def ssh-known-remove!
  (fn (_ path name)
    (def text (File read-all path))
    (def ls (%lines path))
    (def gone (List filter (fn (_ l) (not (null? (%entry (rest l) name)))) ls))
    (unless (null? gone)
      (do (def kept (List map rest (List filter (fn (_ l) (null? (%entry (rest l) name))) ls)))
          (def body (Str8 join "\n" kept))
          (def old (Str8 append path ".old"))
          (File write-all old text)
          (File write-all path body)))
    (List map first gone)))

(provide ssh/known ssh-known-name ssh-known-check ssh-known-types ssh-known-add! ssh-known-find ssh-known-remove! ssh-known-cas ssh-known-ca ssh-known-revoked ssh-revoked-by ssh-revoked-why)
