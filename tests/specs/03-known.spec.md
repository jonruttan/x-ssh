# known_hosts
# @weight 2

What ssh/known writes and matches: a host's name as OpenSSH spells it,
and an Ed25519 key's blob in base64 as a `.pub` line holds it.  Reading
and recording the files, and ssh-keygen -F and -R over them, are proven
live, by tests/oracle/client.sh.

## names

### port 22 is the bare host, any other is bracketed with its port

```ssh
(import ssh/known ssh-known-name)
(write (list (ssh-known-name "example.org" 22) (ssh-known-name "127.0.0.1" 2222)))
```
---
    ("example.org" "[127.0.0.1]:2222")

## keys

### a key's blob is what its .pub line holds

The 32 bytes are those of a key whose `.pub` line is
`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJMxrJbFYrb2hCCDvzVNWbN1TdsP/SQyU80/bLdTv9Oe`.

```ssh
(import x/codec/hex)
(import ssh/pubkey ssh-pubkey-of-line ssh-pubkey-base64)
(write (ssh-pubkey-base64 (ssh-pubkey-of-line "ssh-ed25519" "AAAAC3NzaC1lZDI1NTE5AAAAIJMxrJbFYrb2hCCDvzVNWbN1TdsP/SQyU80/bLdTv9Oe")))
```
---
    "AAAAC3NzaC1lZDI1NTE5AAAAIJMxrJbFYrb2hCCDvzVNWbN1TdsP/SQyU80/bLdTv9Oe"

### an entry names a host among its comma list; comments and markers do not

```ssh
(def %kn-entry (eval (lit %entry) (module ssh/known)))
(write (list (%kn-entry "a,[h]:2222 ssh-ed25519 AAAA" "[h]:2222") (%kn-entry "# h ssh-ed25519 AAAA" "h")
             (%kn-entry "@revoked h ssh-ed25519 AAAA" "h") (%kn-entry "other ssh-ed25519 AAAA" "h")))
```
---
    (("ssh-ed25519" "AAAA") () () ())

## certificate authorities

### @cert-authority lines vouch for the hosts their patterns match, and a CA key is found by type and key

```ssh
(import ssh/known ssh-known-cas ssh-known-ca)
(import ssh/pubkey ssh-pubkey-of-line)
(def ca (ssh-pubkey-of-line "ssh-ed25519" "AAAAC3NzaC1lZDI1NTE5AAAAIH2JR7sSPXocH71bq1ACd0NXLFVPdZNCLDc8si2nlrjn"))
(def other (ssh-pubkey-of-line "ssh-ed25519" "AAAAC3NzaC1lZDI1NTE5AAAAINsNjiDtBHfShprPJc6AMDbvDfEqQbFk16iLbk+iw5Av"))
(def file (pair "kh" (Str8 join "\n" (list "# a comment"
  "@cert-authority *.example.com,!bad.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH2JR7sSPXocH71bq1ACd0NXLFVPdZNCLDc8si2nlrjn"
  "h.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINsNjiDtBHfShprPJc6AMDbvDfEqQbFk16iLbk+iw5Av"
  "@revoked * ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINsNjiDtBHfShprPJc6AMDbvDfEqQbFk16iLbk+iw5Av"))))
(write (list (List map (fn (_ e) (List drop 2 e)) (ssh-known-cas (list file) "H.Example.Com"))
             (ssh-known-cas (list file) "bad.example.com") (ssh-known-cas (list file) "[h.example.com]:2222")
             (ssh-known-ca (list file) "h.example.com" ca) (ssh-known-ca (list file) "h.example.com" other)))
```
---
    ((("kh" 2)) () () ("kh" 2) ())

## revocations

### @revoked lines refuse a key for the hosts their patterns match, under any of the names asked

```ssh
(import ssh/known ssh-known-revoked)
(import ssh/pubkey ssh-pubkey-of-line)
(def ca (ssh-pubkey-of-line "ssh-ed25519" "AAAAC3NzaC1lZDI1NTE5AAAAIH2JR7sSPXocH71bq1ACd0NXLFVPdZNCLDc8si2nlrjn"))
(def other (ssh-pubkey-of-line "ssh-ed25519" "AAAAC3NzaC1lZDI1NTE5AAAAINsNjiDtBHfShprPJc6AMDbvDfEqQbFk16iLbk+iw5Av"))
(def file (pair "kh" (Str8 join "\n" (list "# a comment"
  "h.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH2JR7sSPXocH71bq1ACd0NXLFVPdZNCLDc8si2nlrjn"
  "@revoked *.example.com,!bad.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINsNjiDtBHfShprPJc6AMDbvDfEqQbFk16iLbk+iw5Av"
  "@revoked h ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH2JR7sSPXocH71bq1ACd0NXLFVPdZNCLDc8si2nlrjn"))))
(write (list (ssh-known-revoked (list file) (list "H.Example.Com") other) (ssh-known-revoked (list file) (list "bad.example.com") other)
             (ssh-known-revoked (list file) (list "h.example.com") ca) (ssh-known-revoked (list file) (list "[h]:2222") ca)
             (ssh-known-revoked (list file) (list "[h]:2222" "h") ca)))
```
---
    (("kh" 3) () () () ("kh" 4))

## key revocation lists

### a KRL OpenSSH's ssh-keygen wrote reads, revokes the keys OpenSSH's says it does, and writes again byte for byte

```ssh
(import ssh/krl ssh-krl-unhex ssh-krl-read ssh-krl-bytes ssh-krl-revokes?)
(import ssh/pubkey ssh-pubkey-of-line)
(import x/codec/sha256)
(def ca (ssh-pubkey-of-line "ssh-ed25519" "AAAAC3NzaC1lZDI1NTE5AAAAIDiNDIi4bGiNgczGgtQ7FXn6A8qIevq0mx7wQZEEozOG"))
(def one (ssh-pubkey-of-line "ssh-ed25519" "AAAAC3NzaC1lZDI1NTE5AAAAIP81OSviWAH/36kGJGzSaKDVgBa0RN2/gMSASS6WyyhU"))
(def two (ssh-pubkey-of-line "ssh-ed25519" "AAAAC3NzaC1lZDI1NTE5AAAAIIBbGVf6m2iNS9+mYA7ZsH9srFArVXvW4UY2op8kMvxT"))
(def cert (ssh-pubkey-of-line "ssh-ed25519-cert-v01@openssh.com" "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIHFhDn6fLYxEbA4HL7nK4qLO09P16VwUBJs/dggq7XLfAAAAIP81OSviWAH/36kGJGzSaKDVgBa0RN2/gMSASS6WyyhUAAAAAAAAAAUAAAABAAAAA2lkQQAAAAAAAAAAAAAAAP//////////AAAAAAAAAIIAAAAVcGVybWl0LVgxMS1mb3J3YXJkaW5nAAAAAAAAABdwZXJtaXQtYWdlbnQtZm9yd2FyZGluZwAAAAAAAAAWcGVybWl0LXBvcnQtZm9yd2FyZGluZwAAAAAAAAAKcGVybWl0LXB0eQAAAAAAAAAOcGVybWl0LXVzZXItcmMAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgOI0MiLhsaI2BzMaC1DsVefoDyoh6+rSbHvBBkQSjM4YAAABTAAAAC3NzaC1lZDI1NTE5AAAAQNwvdFQ+ZIVsP5fDJS+ROrI6ejMVJv1IOWFa88brY5Wy4WB/VwHARe5agHIDOhG1Ks3DbVmvVhfaoboRXm7b8g0="))
(def b (ssh-krl-unhex "5353484b524c0a00000000010000000000000009000000006b1b80dd00000000000000000000000000000000010000005e000000330000000b7373682d6564323535313900000020388d0c88b86c688d81ccc682d43b1579fa03ca887afab49b1ef0419104a333860000000022000000120000000000000003000000063fffe000029f2300000007000000036964420200000037000000330000000b7373682d6564323535313900000020805b1957fa9b688d4bdfa6600ed9b07f6cac502b557bd6e14636a29f2432fc53"))
(def krl (ssh-krl-read (first b) (rest b)))
(def again (ssh-krl-bytes krl 0))
(write (list (first krl) (List map rest (List ref 3 krl)) (List map (fn (_ k) (ssh-krl-revokes? krl k)) (list one two cert ca))
             (= (rest again) (rest b)) (str=? (Sha256 hex-n (first again) (rest again)) (Sha256 hex-n (first b) (rest b)))))
```
---
    (9 ((((3 . 7) (10 . 10) (12 . 12) (32 . 48)) ("idB"))) (#f #t #t #f) #t #t)

### serials revoked join where they meet or touch; key ids keep their order; a KRL that does not read says why, in OpenSSH's words

```ssh
(import ssh/krl ssh-krl-new ssh-krl-revoke-serials ssh-krl-revoke-id ssh-krl-read ssh-krl-unhex)
(def k (List fold (fn (_ k r) (ssh-krl-revoke-serials k "" (first r) (rest r))) (ssh-krl-new)
         (list (pair 10 12) (pair 1 1) (pair 13 20) (pair 5 6) (pair 2 3) (pair 30 40) (pair 35 36))))
(def k2 (List fold (fn (_ k i) (ssh-krl-revoke-id k "" i)) k (list "carol" "alice" "bob" "alice")))
(def read (fn (_ h) ((fn (_ b) (ssh-krl-read (first b) (rest b))) (ssh-krl-unhex h))))
(write (list (List map rest (List ref 3 k2))
             (read "5353484b524c0a00000000")
             (read "5353484b524c0a0000000002")
             (read "5353484b524c0b0000000001")
             (read "5353484b524c0a000000000100000000000000000000000000000000000000000000000000000000000000000000000000")))
```
---
    (((((1 . 3) (5 . 6) (10 . 20) (30 . 40)) ("alice" "bob" "carol"))) "incomplete message" "invalid format" "KRL file has invalid magic number" "invalid format")
