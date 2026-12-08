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
