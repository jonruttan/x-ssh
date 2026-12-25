#!/bin/sh
# tests/oracle/server.sh -- x-ssh's sshd, driven by Dropbear's client and
# OpenSSH's.
#
# Usage: X=/path/to/x sh tests/oracle/server.sh DROPBEAR_DIR [PORT]
#
# DROPBEAR_DIR holds a built Dropbear (dbclient, dropbearkey).  A fixture
# is made in a scratch directory: a host key and a Dropbear user key from
# dropbearkey, an OpenSSH user key from ssh-keygen, and both users' public
# lines as the AuthorizedKeysFile the server is given.  The x-ssh server
# is started on 127.0.0.1:PORT, in the foreground with its log on
# standard error, and through it:
#
#   dbclient  `echo hi from the x-ssh server; exit 3`: output and status
#   ssh       the same through OpenSSH's client, which asks whether a
#             key would do before it signs, and sends requests the
#             server declines; the log says so in OpenSSH's words
#   x-ssh     x-ssh's own client, with the Dropbear-format key
#   key types OpenSSH's client with an RSA key and an ECDSA P-384 key,
#             each logged by its type and fingerprint
#   host keys RSA, ECDSA P-256 and P-521 host keys, each signature checked
#             by OpenSSH's client held to its algorithm, P-256's by x-ssh's
#   refused   a key not in authorized_keys is refused
#   input     200000 random bytes through `cksum` on the server's side
#   ciphers   each cipher and MAC served carries 200000 bytes through `cat`
#             and back: OpenSSH's client, x-ssh's, and Dropbear's AES-CTR
#   compression  -C: text and random bytes through `cat` and back under
#             zlib@openssh.com, OpenSSH's client and x-ssh's
#   strict    OpenSSH's client agrees a strict key exchange (OpenSSH's
#             PROTOCOL 1.9), the sequence numbers reset at NEWKEYS
#   rekey     another key exchange: OpenSSH's client starting them under
#             RekeyLimit, with -C and without; a server under RekeyLimit
#             starting them by its bytes, and by its interval when idle
#   sftp      OpenSSH's sftp and scp (SFTP) through Subsystem internal-sftp;
#             sftp-server -R as a Subsystem command refuses a put; an
#             unconfigured subsystem is refused, as the log says
#   sftp client  x-ssh's sftp through x-ssh's ssh -s, OpenSSH's sftp carried by
#             x-ssh's ssh, and x-ssh's sftp -D on OpenSSH's sftp-server: each
#             batch's output as OpenSSH's sftp prints it
#   terminal  OpenSSH's -tt and x-ssh's RequestTTY force get a terminal, its
#             window and TERM; x-ssh at a terminal under expect (shell.exp):
#             a shell, a resize, its exit status, and the ~. escape
#   env       OpenSSH's SetEnv and x-ssh's SendEnv reach the command for
#             a variable AcceptEnv takes, and not for one it does not
#   git       `git clone` over OpenSSH's client from the server's
#             git-upload-pack: the clone's HEAD and its fsck
#   forward   a client's -L served as direct-tcpip channels to the server's
#             own ssh port: x-ssh's client (two connections) and OpenSSH's
#   remote    a client's -R listened for by the server, its connections opened
#             to the client and carried to the server's own ssh port: x-ssh's
#             client (two connections) and OpenSSH's
#   stdio     x-ssh's client's -W through the server to its own ssh port
#   clocks    a client asking a keepalive each second the server answers, a
#             client ending on its own ChannelTimeout, and a server with a
#             ChannelTimeout closing an idle client
#   certificates  OpenSSH's client against an x-ssh server and OpenSSH's sshd
#             each trusting a user CA, with no authorized keys: a good
#             certificate, another principal, expired, not yet valid,
#             force-command, no-pty, source-address taken and refused, a
#             critical option not served, an unknown extension, another CA,
#             no-port-forwarding; output, status and log lines compared;
#             both serving a HostCertificate, taken by OpenSSH's client and
#             x-ssh's from known_hosts's @cert-authority alone, and one for
#             another key refused by -t as OpenSSH's sshd refuses it;
#             ssh-keygen -s beside OpenSSH's, what each says and what
#             OpenSSH's -L reads of each certificate compared, and an x-ssh
#             certificate let into OpenSSH's sshd
#   principals  x-ssh servers and OpenSSH's sshd trusting the user CA: an
#             AuthorizedPrincipalsFile written afresh for each case -- a
#             principal listed or not, the user's own name no longer
#             counting, comments, options from=, command=, no-pty,
#             cert-authority and expiry-time, a line that does not read, the
#             file missing, a directory, unreadable; an
#             AuthorizedPrincipalsCommand, its tokens, environment, output
#             and exit status, a command root does not own and one missing;
#             and an AuthorizedPrincipalsCommandUser who is no one
#   keys command  an AuthorizedKeysCommand's output read as authorized_keys:
#             the key printed or not, among other lines, with options,
#             a cert-authority line, its tokens and environment, its
#             standard error in the log, an exit status of 1, a command
#             root does not own, one missing, one with no arguments and
#             an AuthorizedKeysCommandUser who is no one
#   access    AllowUsers, DenyUsers, AllowGroups and DenyGroups, names,
#             patterns, addresses, groups and lists, over x-ssh servers and
#             OpenSSH's sshd; ForceCommand, SSH_ORIGINAL_COMMAND, over a
#             key's command=, none, and internal-sftp
#   test      -t passes a sound configuration and refuses ChrootDirectory
#   strict violations  a client breaking a strict key exchange with an
#             IGNORE, before its KEXINIT and after, given up as OpenSSH's
#             sshd gives it up: the DISCONNECT and the line logged
#   sealed    a host key under a passphrase refused as OpenSSH's sshd refuses
#             it (sshd -t, beside the system's /usr/sbin/sshd)
#   empty     a keyword with no argument refused as OpenSSH's sshd refuses
#             it, its name as written
#   background  ssh-keygen -A makes the host keys; a server started without
#             -D returns at once, writes its PidFile and serves dbclient
#
# The clients, git and the system's sshd are the oracles.
set -u
db=${1:?a built Dropbear directory}
port=${2:-22322}
X=${X:-x}
fx=$(mktemp -d "${TMPDIR:-/tmp}/x-ssh-server.XXXXXX")
# The launcher pipes the program into the engine, a child of its own,
# so the server's pid is a shell's: the whole tree under it goes.
kill_tree() {
	[ -n "${1:-}" ] || return 0
	for c in $(ps -axo pid,ppid | awk -v p="$1" '$2 == p { print $1 }'); do kill_tree "$c"; done
	kill "$1" 2>/dev/null
}
srvpid=
bgpid=
fwdpid=
xcertpid=
ocertpid=
xakpid=
oakpid=
xrkpid=
orkpid=
apfxpid=
kcxpid=
kfxpid=
knxpid=
apcxpid=
apnxpid=
apopids=
trap 'kill_tree $srvpid; kill_tree $fwdpid; kill_tree $xcertpid; kill_tree $xakpid; kill_tree $xrkpid; kill_tree $apfxpid; kill_tree $apcxpid; kill_tree $apnxpid; kill_tree $kcxpid; kill_tree $kfxpid; kill_tree $knxpid; kill_tree ${acxpid:-}; kill_tree ${svxpid:-}; kill_tree ${rkpid:-}; kill $bgpid ${ocertpid:-} ${oakpid:-} ${orkpid:-} ${apopids:-} ${kopids:-} ${acopid:-} ${svopid:-} 2>/dev/null; chmod -R u+rwx "$fx" 2>/dev/null; rm -rf "$fx"' EXIT
"$db/dropbearkey" -t ed25519 -f "$fx/hostkey" > /dev/null 2>&1
"$db/dropbearkey" -t ed25519 -f "$fx/dbkey" > /dev/null 2>&1
ssh-keygen -q -t ed25519 -N '' -C x-ssh-server -f "$fx/osshkey"
ssh-keygen -q -t ed25519 -N '' -C stranger -f "$fx/stranger"
"$db/dropbearkey" -y -f "$fx/dbkey" 2>/dev/null | grep '^ssh-ed25519 ' > "$fx/authorized_keys"
cat "$fx/osshkey.pub" >> "$fx/authorized_keys"
ssh-keygen -q -t rsa -b 3072 -N '' -C rsa-user -f "$fx/rsakey"
ssh-keygen -q -t ecdsa -b 384 -N '' -C ecdsa-user -f "$fx/ecdsakey"
cat "$fx/rsakey.pub" "$fx/ecdsakey.pub" >> "$fx/authorized_keys"
user=$(id -un)
# the server's options: its own configuration, none of the system's
sshd() {
	"$X" -l ssh -- sshd -f /dev/null -h "$fx/hostkey" -o ListenAddress=127.0.0.1 \
		-o AuthorizedKeysFile="$fx/authorized_keys" -o PidFile=none -o PasswordAuthentication=no "$@"
}
started() {
	i=0
	while ! grep -q "Server listening on 127.0.0.1 port $2." "$1" 2>/dev/null; do
		i=$((i + 1))
		[ $i -lt 600 ] || { echo "FAIL: the server did not start" >&2; cat "$1" >&2; exit 1; }
		sleep 1
	done
}
SHELL=/bin/sh sshd -D -e -p "$port" -o LogLevel=DEBUG1 -o AcceptEnv='XSSH_*' -o 'Subsystem=sftp internal-sftp' \
	-o "Subsystem=ro-sftp $X -l ssh -- sftp-server -R" > "$fx/server.log" 2>&1 &
srvpid=$!
# the listener builds the curves' engines before it listens
started "$fx/server.log" "$port"
# x-ssh's client's home, for its known_hosts
mkdir -p "$fx/home"
ossh="ssh -q -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p $port"
xssh() { HOME="$fx/home" "$X" -l ssh -- ssh -F none -o StrictHostKeyChecking=accept-new -q -p "$port" -i "$fx/dbkey" -l "$user" "$@"; }
failed=0

fail() {
	echo "FAIL: $1" >&2
	cat "$fx/client.err" >&2
	tail -8 "$fx/server.log" >&2
	failed=1
}

# dbclient
out=$("$db/dbclient" -y -y -p "$port" -i "$fx/dbkey" "$user@127.0.0.1" 'echo hi from the x-ssh server; exit 3' < /dev/null 2> "$fx/client.err")
status=$?
if [ "$out" = "hi from the x-ssh server" ] && [ "$status" = 3 ]; then
	echo "ok: dbclient -- output and exit status from the x-ssh server"
else
	fail "dbclient: output '$out' status $status"
fi

# ssh
out=$($ossh -i "$fx/osshkey" "$user@127.0.0.1" 'echo hi from the x-ssh server; exit 3' < /dev/null 2> "$fx/client.err")
status=$?
fp=$(ssh-keygen -l -f "$fx/osshkey" | cut -d' ' -f2)
if [ "$out" = "hi from the x-ssh server" ] && [ "$status" = 3 ] \
	&& grep -q "Accepted publickey for $user from 127.0.0.1 port [0-9]* ssh2: ED25519 $fp" "$fx/server.log"; then
	echo "ok: ssh -- OpenSSH's client too, and the log says so as OpenSSH's sshd would"
else
	fail "ssh: output '$out' status $status"
fi

# x-ssh, both ends: x-ssh's own client against its own server
out=$(xssh 127.0.0.1 'echo both ends in x; exit 4' < /dev/null 2> "$fx/client.err")
status=$?
if [ "$out" = "both ends in x" ] && [ "$status" = 4 ]; then
	echo "ok: x-ssh -- its own client against its own server"
else
	fail "x-ssh: output '$out' status $status"
fi

# refused
$ossh -i "$fx/stranger" "$user@127.0.0.1" true < /dev/null 2> "$fx/client.err"
status=$?
if [ "$status" = 255 ]; then
	echo "ok: refused -- a key not in authorized_keys is turned away"
else
	fail "refused: a stranger's key gave status $status"
fi

# key types: OpenSSH's client with an RSA key, which it signs with as
# rsa-sha2-512 since the server names it in server-sig-algs, then with
# an ECDSA P-384 key; the log names each key as OpenSSH's sshd would
for k in rsa:RSA ecdsa:ECDSA; do
	kind=${k%%:*}; label=${k##*:}
	out=$($ossh -o IdentitiesOnly=yes -i "$fx/${kind}key" "$user@127.0.0.1" "echo by $kind" < /dev/null 2> "$fx/client.err")
	status=$?
	fp=$(ssh-keygen -l -f "$fx/${kind}key.pub" | cut -d' ' -f2)
	if [ "$out" = "by $kind" ] && [ "$status" = 0 ] \
		&& grep -q "Accepted publickey for $user from 127.0.0.1 port [0-9]* ssh2: $label $fp" "$fx/server.log"; then
		echo "ok: key types -- OpenSSH's client with an $label key, logged as OpenSSH's sshd logs it"
	else
		fail "key types: $label output '$out' status $status"
	fi
done

# host keys: a server given RSA, ECDSA P-256 and ECDSA P-521 host keys
# besides its Ed25519 one; OpenSSH's client, held to one algorithm at a
# time and to a known_hosts naming the keys, checks each signature, and
# x-ssh's client, knowing only the P-256 key, takes that one
hport=$((port + 2))
ssh-keygen -q -t rsa -b 3072 -N '' -C rsa-host -f "$fx/rsahost"
ssh-keygen -q -t ecdsa -b 256 -N '' -C ecdsa-host -f "$fx/ecdsahost"
ssh-keygen -q -t ecdsa -b 521 -N '' -C ecdsa521-host -f "$fx/ecdsa521host"
for k in rsahost ecdsahost ecdsa521host; do
	printf '[127.0.0.1]:%s %s\n' "$hport" "$(cut -d' ' -f1-2 "$fx/$k.pub")"
done > "$fx/hostkeys.known"
SHELL=/bin/sh sshd -D -e -p "$hport" -h "$fx/rsahost" -h "$fx/ecdsahost" -h "$fx/ecdsa521host" > "$fx/hostkeys.log" 2>&1 &
hpid=$!
started "$fx/hostkeys.log" "$hport"
for alg in rsa-sha2-512 rsa-sha2-256 ecdsa-sha2-nistp256 ecdsa-sha2-nistp521; do
	out=$(ssh -q -F none -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$fx/hostkeys.known" \
		-o HostKeyAlgorithms=$alg -p "$hport" -i "$fx/osshkey" "$user@127.0.0.1" "echo by $alg" < /dev/null 2> "$fx/client.err")
	if [ "$out" = "by $alg" ]; then
		echo "ok: host keys -- OpenSSH's client checked the server's $alg signature"
	else
		fail "host keys: $alg output '$out'"
	fi
done
mkdir -p "$fx/hkhome/.ssh"
grep nistp256 "$fx/hostkeys.known" > "$fx/hkhome/.ssh/known_hosts"
out=$(HOME="$fx/hkhome" "$X" -l ssh -- ssh -F none -o StrictHostKeyChecking=yes -q -p "$hport" -i "$fx/dbkey" -l "$user" \
	127.0.0.1 'echo by ecdsa' < /dev/null 2> "$fx/client.err")
if [ "$out" = "by ecdsa" ]; then
	echo "ok: host keys -- x-ssh's client, knowing the ECDSA key alone, checked it"
else
	fail "host keys: x-ssh's client said '$out'"
fi
kill_tree $hpid

# input
head -c 200000 /dev/urandom > "$fx/input"
want=$(cksum < "$fx/input")
got=$("$db/dbclient" -y -y -p "$port" -i "$fx/dbkey" "$user@127.0.0.1" cksum < "$fx/input" 2> "$fx/client.err")
if [ "$got" = "$want" ]; then
	echo "ok: input -- 200000 bytes reach the command whole ($want)"
else
	fail "input: the server side's cksum '$got', the client side's '$want'"
fi

# ciphers: each cipher and MAC served, 200000 bytes through `cat` and back,
# by OpenSSH's client, x-ssh's and Dropbear's (its AES-CTR with HMAC-SHA2-256)
suites="chacha20-poly1305@openssh.com aes128-gcm@openssh.com aes256-gcm@openssh.com"
for c in aes128-ctr aes192-ctr aes256-ctr; do
	for m in hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com hmac-sha2-256 hmac-sha2-512; do
		suites="$suites $c/$m"
	done
done
bad=""
for s in $suites; do
	c=${s%%/*}
	case $s in */*) m="-m ${s#*/}" ;; *) m="" ;; esac
	# shellcheck disable=SC2086
	o=$($ossh -i "$fx/osshkey" -c "$c" $m "$user@127.0.0.1" cat < "$fx/input" 2> "$fx/client.err" | cksum)
	# shellcheck disable=SC2086
	x=$(xssh -c "$c" $m 127.0.0.1 cat < "$fx/input" 2>> "$fx/client.err" | cksum)
	[ "$o" = "$want" ] || bad="$bad openssh:$s"
	[ "$x" = "$want" ] || bad="$bad x-ssh:$s"
done
for s in aes128-ctr/hmac-sha2-256 aes256-ctr/hmac-sha2-256; do
	d=$("$db/dbclient" -y -y -p "$port" -i "$fx/dbkey" -c "${s%%/*}" -m "${s#*/}" "$user@127.0.0.1" cat < "$fx/input" 2>> "$fx/client.err" | cksum)
	[ "$d" = "$want" ] || bad="$bad dropbear:$s"
done
if [ -z "$bad" ]; then
	echo "ok: ciphers -- every cipher and MAC carries 200000 bytes both ways, for OpenSSH's client, x-ssh's and Dropbear's"
else
	fail "ciphers:$bad"
fi

# compression: -C, text and random bytes through `cat` and back, by
# OpenSSH's client, which says it agreed zlib@openssh.com each way, and x-ssh's
awk 'BEGIN { for (i = 0; i < 20000; i++) printf "line %d of the compressed text\n", i }' > "$fx/z.in"
cat "$fx/input" >> "$fx/z.in"
zwant=$(cksum < "$fx/z.in")
o=$(ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$port" -v -C -i "$fx/osshkey" "$user@127.0.0.1" cat < "$fx/z.in" 2> "$fx/client.err" | cksum)
agreed=$(grep -c "compression: zlib@openssh.com" "$fx/client.err")
x=$(xssh -C 127.0.0.1 cat < "$fx/z.in" 2>> "$fx/client.err" | cksum)
if [ "$o" = "$zwant" ] && [ "$x" = "$zwant" ] && [ "$agreed" = 2 ]; then
	echo "ok: compression -- -C carries $(wc -c < "$fx/z.in" | tr -d ' ') bytes both ways under zlib@openssh.com, for OpenSSH's client and x-ssh's"
else
	fail "compression: OpenSSH '$o', x-ssh '$x', wanted '$zwant'; zlib agreed $agreed ways"
fi

# strict: OpenSSH's client agrees a strict key exchange with this server
# (OpenSSH's PROTOCOL 1.9), each way's sequence number put back to 0 at
# NEWKEYS, and the command's output comes through under the keys after
o=$(ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$port" -vvv -i "$fx/osshkey" "$user@127.0.0.1" 'echo in' < /dev/null 2> "$fx/strict.err")
if [ "$o" = in ] && grep -q "will use strict KEX ordering" "$fx/strict.err" \
	&& grep -q "resetting send seqnr" "$fx/strict.err" && grep -q "resetting read seqnr" "$fx/strict.err"; then
	echo "ok: strict -- OpenSSH's client and this server agree a strict key exchange, the sequence numbers reset at NEWKEYS"
else
	tail -20 "$fx/strict.err" >> "$fx/client.err"
	fail "strict: OpenSSH's client said '$o' over a strict key exchange"
fi

# rekey: another key exchange, OpenSSH's client starting them under
# RekeyLimit 64K against this server, with -C and without; then a second
# server under RekeyLimit 64K 2 starting them, by its bytes and by its
# interval over an idle session; what went through `cat` whole each time
o=$(ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$port" -v -o RekeyLimit=64K \
	-i "$fx/osshkey" "$user@127.0.0.1" cat < "$fx/z.in" 2> "$fx/rekey.err" | cksum)
oc=$(ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$port" -v -C -o RekeyLimit=64K \
	-i "$fx/osshkey" "$user@127.0.0.1" cat < "$fx/z.in" 2> "$fx/rekeyc.err" | cksum)
sent=$(grep -c "SSH2_MSG_KEXINIT sent" "$fx/rekey.err"); sentc=$(grep -c "SSH2_MSG_KEXINIT sent" "$fx/rekeyc.err")
if [ "$o" = "$zwant" ] && [ "$oc" = "$zwant" ] && [ "$sent" -gt 2 ] && [ "$sentc" -gt 2 ]; then
	echo "ok: rekey -- OpenSSH's client starts another key exchange, $((sent - 1)) and $((sentc - 1)) under -C, and $(wc -c < "$fx/z.in" | tr -d ' ') bytes come back whole"
else
	tail -5 "$fx/rekey.err" "$fx/rekeyc.err" >> "$fx/client.err"
	fail "rekey: OpenSSH's client '$o', '$oc' under -C, wanted '$zwant'; $sent and $sentc KEXINITs sent"
fi
rkport=$((port + 120))
sshd -D -e -p "$rkport" -o "RekeyLimit=64K 2" > "$fx/rk.log" 2>&1 &
rkpid=$!
started "$fx/rk.log" "$rkport"
o=$(ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$rkport" -v \
	-i "$fx/osshkey" "$user@127.0.0.1" cat < "$fx/z.in" 2> "$fx/rekeys.err" | cksum)
got=$(grep -c "SSH2_MSG_KEXINIT received" "$fx/rekeys.err")
idle=$(ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p "$rkport" -v \
	-i "$fx/osshkey" "$user@127.0.0.1" 'sleep 5; echo idle' < /dev/null 2> "$fx/rekeyi.err")
goti=$(grep -c "SSH2_MSG_KEXINIT received" "$fx/rekeyi.err")
kill_tree "$rkpid"; rkpid=
if [ "$o" = "$zwant" ] && [ "$got" -gt 2 ] && [ "$idle" = idle ] && [ "$goti" -gt 1 ]; then
	echo "ok: rekey -- this server starts another key exchange, $((got - 1)) by RekeyLimit's bytes, $((goti - 1)) by its interval over an idle session"
else
	tail -5 "$fx/rekeys.err" "$fx/rekeyi.err" >> "$fx/client.err"
	fail "rekey: this server's RekeyLimit: '$o', wanted '$zwant', $got KEXINITs; idle said '$idle', $goti KEXINITs"
fi

# sftp: Subsystem sftp internal-sftp served to OpenSSH's sftp (a file put
# and got back whole, a directory made, a rename, removes) and to its scp,
# which speaks SFTP unless told -O; Subsystem ro-sftp runs sftp-server -R
# as a command, which refuses a put; a subsystem not configured is refused
mkdir "$fx/sftp"
printf 'cd %s\nput %s d1\nmkdir dir\nrename d1 dir/d2\nls -l dir\nget dir/d2 %s\nrm dir/d2\nrmdir dir\n' \
	"$fx/sftp" "$fx/input" "$fx/sftp.back" > "$fx/sftp.batch"
sftp -q -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$fx/osshkey" \
	-P "$port" -b "$fx/sftp.batch" "$user@127.0.0.1" > "$fx/sftp.out" 2> "$fx/client.err"
status=$?
scp -q -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$fx/osshkey" \
	-P "$port" "$fx/input" "$user@127.0.0.1:$fx/sftp/s1" 2>> "$fx/client.err" \
	&& scp -q -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$fx/osshkey" \
		-P "$port" "$user@127.0.0.1:$fx/sftp/s1" "$fx/scp.back" 2>> "$fx/client.err"
sstatus=$?
printf 'put %s %s/r1\n' "$fx/input" "$fx/sftp" > "$fx/ro.batch"
sftp -q -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$fx/osshkey" \
	-P "$port" -s ro-sftp -b "$fx/ro.batch" "$user@127.0.0.1" > /dev/null 2> "$fx/ro.err"
rstatus=$?
$ossh -i "$fx/osshkey" -s "$user@127.0.0.1" nosuch < /dev/null > /dev/null 2>> "$fx/client.err"
nstatus=$?
if [ "$status" = 0 ] && cmp -s "$fx/input" "$fx/sftp.back" && grep -Eq ' (dir/)?d2$' "$fx/sftp.out" \
	&& [ ! -e "$fx/sftp/dir" ] && [ "$sstatus" = 0 ] && cmp -s "$fx/input" "$fx/scp.back" \
	&& [ "$rstatus" != 0 ] && grep -q 'Permission denied' "$fx/ro.err" && [ ! -e "$fx/sftp/r1" ] \
	&& [ "$nstatus" = 255 ] && grep -q 'subsystem request for nosuch failed, subsystem not found' "$fx/server.log"; then
	echo "ok: sftp -- OpenSSH's sftp and scp through internal-sftp; sftp-server -R refuses a put; an unknown subsystem is refused"
else
	fail "sftp: status $status, scp $sstatus, read-only $rstatus ($(cat "$fx/ro.err")), unknown $nstatus"
	cat "$fx/sftp.out" >&2
fi

# sftp client: x-ssh's sftp, its ssh x-ssh's by -S, through the server's
# internal-sftp, says what OpenSSH's sftp says of one batch and leaves
# what it leaves; OpenSSH's sftp carried by x-ssh's ssh the same; x-ssh's
# sftp -D on OpenSSH's sftp-server, where one is installed, as OpenSSH's
cat > "$fx/xssh-for-sftp" <<XSSH
#!/bin/sh
HOME="$fx/home" exec "$X" -l ssh -- ssh -F none -o StrictHostKeyChecking=accept-new -q -p "$port" -i "$fx/dbkey" -l "$user" "\$@"
XSSH
chmod +x "$fx/xssh-for-sftp"
sftp_tree() { rm -rf "$fx/sc" && mkdir -p "$fx/sc/dir" && printf 'one\n' > "$fx/sc/dir/a" && printf 'two\n' > "$fx/sc/dir/b"; }
printf 'cd %s/sc\nls dir\nput %s up\nmkdir new\nrename up new/moved\nls new\nget new/moved %s/sc/back\nget -r dir %s/sc/copy\nchmod 600 new/moved\nrm new/moved\nrmdir new\npwd\n' \
	"$fx" "$fx/input" "$fx" "$fx" > "$fx/sc.batch"
sftp_tree
sftp -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$fx/osshkey" \
	-P "$port" -b "$fx/sc.batch" "$user@127.0.0.1" > "$fx/sc.want" 2> "$fx/client.err"
wstatus=$?
sftp_tree
"$X" -l ssh -- sftp -S "$fx/xssh-for-sftp" -b "$fx/sc.batch" 127.0.0.1 > "$fx/sc.got" 2>> "$fx/client.err"
gstatus=$?
cmp -s "$fx/input" "$fx/sc/back" && cmp -s "$fx/sc/dir/b" "$fx/sc/copy/b" && [ ! -e "$fx/sc/new" ]
left=$?
sftp_tree
sftp -S "$fx/xssh-for-sftp" -b "$fx/sc.batch" 127.0.0.1 > "$fx/sc.carried" 2>> "$fx/client.err"
cstatus=$?
dstatus=none
for s in /usr/libexec/sftp-server /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server; do
	[ -x "$s" ] || continue
	sftp_tree
	sftp -D "$s" -b "$fx/sc.batch" > "$fx/sc.dwant" 2>> "$fx/client.err"
	sftp_tree
	"$X" -l ssh -- sftp -D "$s" -b "$fx/sc.batch" > "$fx/sc.dgot" 2>> "$fx/client.err"
	dstatus=$?
	cmp -s "$fx/sc.dwant" "$fx/sc.dgot" || dstatus="differs"
	break
done
if [ "$wstatus" = 0 ] && [ "$gstatus" = 0 ] && [ "$left" = 0 ] && cmp -s "$fx/sc.want" "$fx/sc.got" \
	&& [ "$cstatus" = 0 ] && cmp -s "$fx/sc.want" "$fx/sc.carried" && [ "$dstatus" != differs ] && [ "$dstatus" != 1 ]; then
	echo "ok: sftp client -- x-ssh's sftp says and does what OpenSSH's does; OpenSSH's sftp carried by x-ssh's ssh; -D on OpenSSH's sftp-server ($dstatus)"
else
	fail "sftp client: OpenSSH's $wstatus, x-ssh's $gstatus, files $left, carried $cstatus, -D $dstatus"
	diff "$fx/sc.want" "$fx/sc.got" >&2
	[ -f "$fx/sc.dgot" ] && diff "$fx/sc.dwant" "$fx/sc.dgot" >&2
fi

# env: AcceptEnv XSSH_* takes OpenSSH's SetEnv and x-ssh's SendEnv, and
# leaves a variable it does not name behind
out=$($ossh -i "$fx/osshkey" -o SetEnv="XSSH_ONE=from-openssh OTHER_ONE=kept-out" "$user@127.0.0.1" 'echo "$XSSH_ONE/${OTHER_ONE:-none}"' < /dev/null 2> "$fx/client.err")
out2=$(XSSH_TWO=from-x-ssh xssh -o SendEnv=XSSH_TWO 127.0.0.1 'echo "$XSSH_TWO"' < /dev/null 2> "$fx/client.err")
if [ "$out" = "from-openssh/none" ] && [ "$out2" = "from-x-ssh" ]; then
	echo "ok: env -- AcceptEnv takes what it names from either client, and nothing else"
else
	fail "env: OpenSSH's '$out', x-ssh's '$out2'"
fi

# terminal: OpenSSH's -tt gets a terminal on the server, TERM carried;
# x-ssh's RequestTTY force sends its window, from COLUMNS and LINES where
# standard input is no terminal; and x-ssh at a terminal (expect): a
# shell, its window and a resize, its exit status, and ~.
out=$(TERM=xterm-x-ssh $ossh -tt -i "$fx/osshkey" "$user@127.0.0.1" 'tty; echo "term=$TERM"' < /dev/null 2> "$fx/client.err" | tr -d '\r')
out2=$(env COLUMNS=101 LINES=33 TERM=xterm-x-ssh HOME="$fx/home" "$X" -l ssh -- ssh -F none -o StrictHostKeyChecking=accept-new -q -p "$port" -i "$fx/dbkey" -l "$user" \
	-o RequestTTY=force 127.0.0.1 'stty size; echo "term=$TERM"' < /dev/null 2> "$fx/client.err" | tr -d '\r')
if printf '%s\n' "$out" | grep -q '^/dev/' && printf '%s\n' "$out" | grep -qx 'term=xterm-x-ssh' \
	&& printf '%s\n' "$out2" | grep -qx '33 101' && printf '%s\n' "$out2" | grep -qx 'term=xterm-x-ssh'; then
	echo "ok: terminal -- OpenSSH's -tt and x-ssh's RequestTTY force get a terminal, window and TERM"
else
	fail "terminal: OpenSSH's '$out', x-ssh's '$out2'"
fi
if expect "$(dirname "$0")/shell.exp" "$port" "$fx/dbkey" "$user" "$fx/home" > "$fx/shell.out" 2>&1 && grep -qx ok "$fx/shell.out"; then
	echo "ok: shell -- x-ssh at a terminal: a shell, its window and a resize, its exit status, and ~."
else
	fail "shell: $(cat "$fx/shell.out")"
fi

# git
src="$fx/src.git"
git init -q --bare "$src"
git init -q "$fx/work"
( cd "$fx/work" && printf 'one\n' > a && git add a \
	&& git -c user.name=o -c user.email=o@o commit -q -m first \
	&& printf 'two\n' >> a && git -c user.name=o -c user.email=o@o commit -q -am second \
	&& git push -q "$src" HEAD:refs/heads/main )
GIT_SSH_COMMAND="$ossh -i $fx/osshkey" git clone -q -b main "ssh://$user@127.0.0.1$src" "$fx/dst" 2> "$fx/client.err"
want=$(git -C "$src" rev-parse main)
got=$(git -C "$fx/dst" rev-parse HEAD 2>/dev/null)
if [ "$got" = "$want" ] && git -C "$fx/dst" fsck --no-progress > /dev/null 2>> "$fx/client.err"; then
	echo "ok: git -- a clone from the x-ssh server has $want and checks clean"
else
	fail "git: the clone's HEAD '$got', the repository's '$want'"
fi

# forward: a client's -L served as direct-tcpip channels, to the server's
# own ssh port: x-ssh's client, then OpenSSH's, two connections each
fport=$((port + 10))
xssh -N -L "$fport:127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/fwd.err" &
fwdpid=$!
i=0
while ! nc -z 127.0.0.1 "$fport" 2>/dev/null && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
one=$(nc -w 15 127.0.0.1 "$fport" < /dev/null 2>/dev/null | head -c 13)
two=$(nc -w 15 127.0.0.1 "$fport" < /dev/null 2>/dev/null | head -c 13)
kill_tree $fwdpid
fwdpid=
if [ "$one" = "SSH-2.0-x-ssh" ] && [ "$two" = "SSH-2.0-x-ssh" ]; then
	echo "ok: forward -- x-ssh's -L is served through the x-ssh server, two connections in turn"
else
	fail "forward: x-ssh's client read '$one' then '$two'"; cat "$fx/fwd.err" >&2
fi
oport=$((port + 11))
$ossh -i "$fx/osshkey" -N -L "$oport:127.0.0.1:$port" "$user@127.0.0.1" < /dev/null 2> "$fx/fwd.err" &
fwdpid=$!
i=0
while ! nc -z 127.0.0.1 "$oport" 2>/dev/null && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
one=$(nc -w 15 127.0.0.1 "$oport" < /dev/null 2>/dev/null | head -c 13)
kill $fwdpid 2>/dev/null
fwdpid=
if [ "$one" = "SSH-2.0-x-ssh" ]; then
	echo "ok: forward -- OpenSSH's -L is served through the x-ssh server"
else
	fail "forward: OpenSSH's client read '$one'"; cat "$fx/fwd.err" >&2
fi

# remote: a client's -R listened for by the x-ssh server, its connections
# opened to the client and carried to the server's own ssh port: x-ssh's
# client, then OpenSSH's
rport=$((port + 20))
xssh -N -R "$rport:127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/fwd.err" &
fwdpid=$!
i=0
while [ "$(grep -c "remote forward on" "$fx/server.log")" -lt 1 ] && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
one=$(nc -w 15 127.0.0.1 "$rport" < /dev/null 2>/dev/null | head -c 13)
two=$(nc -w 15 127.0.0.1 "$rport" < /dev/null 2>/dev/null | head -c 13)
kill_tree $fwdpid
fwdpid=
if [ "$one" = "SSH-2.0-x-ssh" ] && [ "$two" = "SSH-2.0-x-ssh" ]; then
	echo "ok: remote -- x-ssh's -R is listened for by the x-ssh server, two connections in turn"
else
	fail "remote: x-ssh's client read '$one' then '$two'"; cat "$fx/fwd.err" >&2; tail -5 "$fx/server.log" >&2
fi
oport=$((port + 21))
$ossh -i "$fx/osshkey" -N -R "$oport:127.0.0.1:$port" "$user@127.0.0.1" < /dev/null 2> "$fx/fwd.err" &
fwdpid=$!
i=0
while [ "$(grep -c "remote forward on" "$fx/server.log")" -lt 2 ] && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
one=$(nc -w 15 127.0.0.1 "$oport" < /dev/null 2>/dev/null | head -c 13)
kill $fwdpid 2>/dev/null
fwdpid=
if [ "$one" = "SSH-2.0-x-ssh" ]; then
	echo "ok: remote -- OpenSSH's -R is listened for by the x-ssh server"
else
	fail "remote: OpenSSH's client read '$one'"; cat "$fx/fwd.err" >&2; tail -5 "$fx/server.log" >&2
fi

# stdio: x-ssh's client's -W through the x-ssh server to its own ssh port
out=$(xssh -W "127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/fwd.err" | head -c 13)
if [ "$out" = "SSH-2.0-x-ssh" ]; then
	echo "ok: stdio -- -W through the x-ssh server carries its own version line"
else
	fail "stdio: read '$out'"
	cat "$fx/fwd.err" >&2; tail -5 "$fx/server.log" >&2
fi

# clocks: x-ssh's client kept alive by keepalives the x-ssh server
# answers, then ending on its own ChannelTimeout; and a server with a
# ChannelTimeout closing an idle Dropbear client
xssh -N -o ServerAliveInterval=1 127.0.0.1 < /dev/null > /dev/null 2> "$fx/fwd.err" &
fwdpid=$!
sleep 12
if kill -0 $fwdpid 2>/dev/null; then
	echo "ok: clocks -- a client asking a keepalive each second is still up after 12s"
else
	fail "clocks: the ServerAliveInterval 1 client is gone"; cat "$fx/fwd.err" >&2
fi
kill_tree $fwdpid
fwdpid=
start=$(date +%s)
xssh -N -o ChannelTimeout=global=2 127.0.0.1 < /dev/null > /dev/null 2> "$fx/fwd.err"
status=$?
took=$(( $(date +%s) - start ))
if [ "$status" = 255 ] && [ $took -lt 40 ] && grep -q 'ChannelTimeout' "$fx/fwd.err"; then
	echo "ok: clocks -- ChannelTimeout ends the connection on the client's clock (${took}s)"
else
	fail "clocks: ChannelTimeout client status $status after ${took}s"; cat "$fx/fwd.err" >&2
fi
iport=$((port + 30))
sshd -D -e -p "$iport" -o ChannelTimeout=global=2 > "$fx/idle.log" 2>&1 &
idlepid=$!
started "$fx/idle.log" "$iport"
start=$(date +%s)
"$db/dbclient" -y -y -p "$iport" -i "$fx/dbkey" -N "$user@127.0.0.1" < /dev/null > /dev/null 2> "$fx/client.err"
took=$(( $(date +%s) - start ))
kill_tree $idlepid
if [ $took -lt 40 ] && grep -q 'idle past ChannelTimeout' "$fx/idle.log"; then
	echo "ok: clocks -- a server with a ChannelTimeout closes an idle client (${took}s)"
else
	fail "clocks: the ChannelTimeout server kept the client ${took}s"; cat "$fx/idle.log" >&2
fi

# certificates: an x-ssh server and OpenSSH's sshd, each trusting a user
# CA and with no authorized keys, so a certificate alone lets a user in;
# each case run by OpenSSH's client against both, the output, the status
# and the log's certificate lines compared
ssh-keygen -q -t ed25519 -N '' -f "$fx/certhost"
# the host key certified by a host CA, served by both
ssh-keygen -q -t ed25519 -N '' -C host-ca -f "$fx/hca"
ssh-keygen -q -s "$fx/hca" -h -I certhost -n 127.0.0.1 "$fx/certhost.pub"
ssh-keygen -q -t ed25519 -N '' -C user-ca -f "$fx/uca"
ssh-keygen -q -t ed25519 -N '' -C other-ca -f "$fx/oca"
printf '#!/bin/sh\necho "forced: $SSH_ORIGINAL_COMMAND"\n' > "$fx/forced"
chmod +x "$fx/forced"
mkdir -p "$fx/uc"
# NAME|the CA|ssh-keygen's options for the certificate|the client's arguments
certcases="good|uca||echo in
principal|uca|-n nobody|echo in
expired|uca|-V 20200101:20200102|echo in
not yet valid|uca|-V +52w:+104w|echo in
force-command|uca|-O force-command=$fx/forced|echo asked
no-pty|uca|-O no-pty|-tt tty
source-address taken|uca|-O source-address=127.0.0.0/8,10.1.2.3|echo in
source-address refused|uca|-O source-address=10.0.0.0/8|echo in
critical option|uca|-O critical:frob@example.com=x|echo in
extension|uca|-O extension:custom@example.com|echo in
other CA|oca||echo in
no-port-forwarding|uca|-O no-port-forwarding|-W 127.0.0.1:22"
i=0
while IFS='|' read -r name ca opts args; do
	i=$((i + 1))
	ssh-keygen -q -t ed25519 -N '' -C "c$i" -f "$fx/uc/c$i"
	case $opts in -n\ *) n= ;; *) n="-n $user" ;; esac
	# shellcheck disable=SC2086
	ssh-keygen -q -s "$fx/$ca" -I "c$i" $n $opts "$fx/uc/c$i.pub"
done <<CASES
$certcases
CASES
xport=$((port + 40))
cport=$((port + 41))
"$X" -l ssh -- sshd -D -e -f /dev/null -h "$fx/certhost" -p "$xport" -o ListenAddress=127.0.0.1 -o PidFile=none \
	-o AuthorizedKeysFile=none -o PasswordAuthentication=no -o TrustedUserCAKeys="$fx/uca.pub" -o HostCertificate="$fx/certhost-cert.pub" -o LogLevel=VERBOSE > "$fx/xcert.log" 2>&1 &
xcertpid=$!
printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/certhost\nHostCertificate %s/certhost-cert.pub\nTrustedUserCAKeys %s/uca.pub\nAuthorizedKeysFile none\nPidFile none\nUsePAM no\nStrictModes no\nPerSourcePenalties no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel VERBOSE\n' \
	"$cport" "$fx" "$fx" "$fx" > "$fx/ocert_config"
/usr/sbin/sshd -D -e -f "$fx/ocert_config" > "$fx/ocert.log" 2>&1 &
ocertpid=$!
started "$fx/xcert.log" "$xport"
started "$fx/ocert.log" "$cport"
# a log's certificate lines from a line on, ports taken out
certlines() {
	tail -n "+$2" "$1" | tr -d '\r' | grep -E 'Refusing certificate|Accepted certificate|Accepted publickey|Authentication tried|Certificate (critical option|extension)' \
		| sed 's/ port [0-9]*//'
}
# OpenSSH's client through a port with case i's key: its output, then its status
certrun() {
	# shellcheck disable=SC2086
	ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
		-o IdentitiesOnly=yes -o IdentityAgent=none -i "$fx/uc/c$i" -p "$1" -l "$user" $2 < /dev/null > "$fx/cert.out" 2>&1
	s=$?
	tr -d '\r' < "$fx/cert.out"
	echo "status $s"
}
i=0
while IFS='|' read -r name ca opts args; do
	i=$((i + 1))
	case $args in -W*) a="$args 127.0.0.1" ;; -tt*) a="-tt 127.0.0.1 ${args#-tt }" ;; *) a="127.0.0.1 $args" ;; esac
	xl=$(($(wc -l < "$fx/xcert.log") + 1)); ol=$(($(wc -l < "$fx/ocert.log") + 1))
	xo=$(certrun "$xport" "$a"); oo=$(certrun "$cport" "$a")
	sleep 1
	xg=$(certlines "$fx/xcert.log" "$xl"); og=$(certlines "$fx/ocert.log" "$ol")
	if [ "$xo" = "$oo" ] && [ "$xg" = "$og" ]; then
		echo "ok: certificates -- $name: $(printf '%s' "$xo" | tr '\n' ' ') ($(printf '%s\n' "$xg" | grep -c .) log lines alike)"
	else
		printf 'x-ssh:\n%s\n%s\nOpenSSH:\n%s\n%s\n' "$xo" "$xg" "$oo" "$og" > "$fx/client.err"
		fail "certificates: $name"
	fi
done <<CASES
$certcases
CASES
# host certificates: known_hosts trusting only the host CA, checked
# strictly, OpenSSH's client against both servers, and x-ssh's against
# its own
printf '@cert-authority [127.0.0.1]:%s,[127.0.0.1]:%s %s\n' "$xport" "$cport" "$(cat "$fx/hca.pub")" > "$fx/hca_known"
i=1
for p in "$xport" "$cport"; do
	ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$fx/hca_known" -o LogLevel=ERROR \
		-o IdentitiesOnly=yes -o IdentityAgent=none -i "$fx/uc/c$i" -p "$p" -l "$user" 127.0.0.1 'echo in' < /dev/null > "$fx/cert.out" 2>&1
	s=$?
	printf '%s status %s\n' "$(tr -d '\r' < "$fx/cert.out")" $s > "$fx/host.$p"
done
HOME="$fx/home" "$X" -l ssh -- ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$fx/hca_known" \
	-o IdentitiesOnly=yes -o IdentityAgent=none -i "$fx/uc/c1" -p "$xport" -l "$user" 127.0.0.1 'echo in' < /dev/null > "$fx/cert.out" 2>&1
xs=$?
if [ "$(cat "$fx/host.$xport")" = "in status 0" ] && cmp -s "$fx/host.$xport" "$fx/host.$cport" \
	&& [ "$(cat "$fx/cert.out")" = in ] && [ $xs = 0 ]; then
	echo "ok: certificates -- HostCertificate: OpenSSH's client and x-ssh's take the host by its CA alone"
else
	cat "$fx/host.$xport" "$fx/host.$cport" "$fx/cert.out" > "$fx/client.err"
	fail "certificates: HostCertificate"
fi
# a HostCertificate for another key, refused by -t as OpenSSH's sshd refuses it
"$X" -l ssh -- sshd -t -f /dev/null -h "$fx/certhost" -o HostCertificate="$fx/uc/c1-cert.pub" > "$fx/hc.ours" 2>&1; s=$?
ours="$(tr -d '\r' < "$fx/hc.ours") status $s"
/usr/sbin/sshd -t -f /dev/null -h "$fx/certhost" -o HostCertificate="$fx/uc/c1-cert.pub" > "$fx/hc.theirs" 2>&1; s=$?
theirs="$(tr -d '\r' < "$fx/hc.theirs") status $s"
if [ "$ours" = "$theirs" ]; then
	echo "ok: certificates -- a HostCertificate for another key: $ours"
else
	fail "certificates: a HostCertificate for another key: x-ssh '$ours', OpenSSH '$theirs'"
fi

# authorized_keys options: an x-ssh server and OpenSSH's sshd reading one
# authorized_keys file, written afresh for each case: a line naming the
# case's key, or a cert-authority line naming the user CA; each case run
# by OpenSSH's client against both, the output, the status and the log's
# key lines compared
mkdir -p "$fx/ak"
# a port for the remote forwards permitlisten limits
lport=$((port + 44))
# NAME|the line's options|own: the case's key, ca: the user CA's|- or ssh-keygen's options for a certificate|the client's arguments
akcases="no options||own|-|echo in
command|command=\"$fx/forced\"|own|-|echo asked
from taken|from=\"127.0.0.1,10.*\"|own|-|echo in
from refused|from=\"10.0.0.0/8\"|own|-|echo in
from negated|from=\"!127.0.0.1,*\"|own|-|echo in
from pattern|FROM=\"127.0.?.1\"|own|-|echo in
no-pty|no-pty|own|-|-tt tty
restrict|restrict|own|-|-tt tty
restrict then pty|restrict,pty|own|-|-tt tty
no-port-forwarding|no-port-forwarding|own|-|-W 127.0.0.1:22
environment|environment=\"A=b\",no-agent-forwarding|own|-|echo in
unknown option|bogus|own|-|echo in
open quote|command=\"x|own|-|echo in
principals on a plain key|principals=\"$user\"|own|-|echo in
cert-authority|cert-authority|ca|+|echo in
cert-authority, the CA's own key|cert-authority|ca|-|echo in
a CA without cert-authority||ca|+|echo in
principals taken|cert-authority,principals=\"bob,alice\"|ca|-n alice|echo in
principals refused|cert-authority,principals=\"bob\"|ca|-n alice|echo in
cert-authority and no-pty|cert-authority,no-pty|ca|+|-tt tty
forced commands alike|cert-authority,command=\"$fx/forced\"|ca|-O force-command=$fx/forced|echo asked
forced commands differ|cert-authority,command=\"$fx/forced\"|ca|-O force-command=/bin/true|echo asked
certificate's command|cert-authority|ca|-O force-command=$fx/forced|echo asked
source-address refused|cert-authority|ca|-O source-address=10.0.0.0/8|echo in
expired|cert-authority|ca|-V 20200101:20200102|echo in
expiry-time past|expiry-time=\"20200101\"|own|-|echo in
expiry-time to come|EXPIRY-TIME=\"20990101\",expiry-time=\"20980101Z\"|own|-|echo in
permitopen taken|permitopen=\"127.0.0.1:1\",permitopen=\"h:2\"|own|-|-W 127.0.0.1:1
permitopen refused|permitopen=\"127.0.0.1:2\"|own|-|-W 127.0.0.1:1
permitopen any port|permitopen=\"127.0.0.1:*\"|own|-|-W 127.0.0.1:1
permitopen by name|permitopen=\"localhost:1\"|own|-|-W 127.0.0.1:1
bad permitopen|permitopen=\"127.0.0.1\"|own|-|echo in
permitlisten bare port|permitlisten=\"$lport\"|own|-|-R $lport:127.0.0.1:1 127.0.0.1 echo in
permitlisten host|permitlisten=\"localhost:$lport\"|own|-|-R $lport:127.0.0.1:1 127.0.0.1 echo in
permitlisten pattern|permitlisten=\"local*:*\"|own|-|-R $lport:127.0.0.1:1 127.0.0.1 echo in
permitlisten refused|permitlisten=\"$((lport + 1))\"|own|-|-R $lport:127.0.0.1:1 127.0.0.1 echo in
permitlisten on a cert-authority line|cert-authority,permitlisten=\"127.0.0.1:$lport\"|ca|+|-R $lport:127.0.0.1:1 127.0.0.1 echo in"
i=0
while IFS='|' read -r name opts key cert args; do
	i=$((i + 1))
	ssh-keygen -q -t ed25519 -N '' -C "a$i" -f "$fx/ak/a$i"
	[ "$cert" = - ] && continue
	case $cert in +) cert= ;; esac
	case $cert in -n\ *) n= ;; *) n="-n $user" ;; esac
	# shellcheck disable=SC2086
	ssh-keygen -q -s "$fx/uca" -I "a$i" $n $cert "$fx/ak/a$i.pub"
done <<CASES
$akcases
CASES
xakport=$((port + 42))
oakport=$((port + 43))
"$X" -l ssh -- sshd -D -e -f /dev/null -h "$fx/certhost" -p "$xakport" -o ListenAddress=127.0.0.1 -o PidFile=none \
	-o AuthorizedKeysFile="$fx/ak_keys" -o PasswordAuthentication=no -o LogLevel=VERBOSE > "$fx/xak.log" 2>&1 &
xakpid=$!
printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/certhost\nAuthorizedKeysFile %s/ak_keys\nPidFile none\nUsePAM no\nStrictModes no\nPerSourcePenalties no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel VERBOSE\n' \
	"$oakport" "$fx" "$fx" > "$fx/oak_config"
/usr/sbin/sshd -D -e -f "$fx/oak_config" > "$fx/oak.log" 2>&1 &
oakpid=$!
started "$fx/xak.log" "$xakport"
started "$fx/oak.log" "$oakport"
# a log's key lines from a line on, ports taken out
aklines() {
	tail -n "+$2" "$1" | tr -d '\r' \
		| grep -E 'Accepted (key|certificate|publickey)|Refusing certificate|Authentication tried|Refused by key options|invalid key option|but the request was denied' \
		| sed 's/ port [0-9]*//'
}
# OpenSSH's client through a port with an identity
akrun() {
	# shellcheck disable=SC2086
	ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
		-o IdentitiesOnly=yes -o IdentityAgent=none -i "$3" -p "$1" -l "$user" $2 < /dev/null > "$fx/ak.out" 2>&1
	s=$?
	tr -d '\r' < "$fx/ak.out"
	echo "status $s"
}
i=0
while IFS='|' read -r name opts key cert args; do
	i=$((i + 1))
	if [ "$key" = own ]; then pub="$fx/ak/a$i.pub"; else pub="$fx/uca.pub"; fi
	if [ "$key" = ca ] && [ "$cert" = - ]; then id="$fx/uca"; else id="$fx/ak/a$i"; fi
	if [ -n "$opts" ]; then printf '%s %s\n' "$opts" "$(cat "$pub")"; else cat "$pub"; fi > "$fx/ak_keys"
	case $args in -W*) a="$args 127.0.0.1" ;; -R*) a="-o ExitOnForwardFailure=yes $args" ;; -tt*) a="-tt 127.0.0.1 ${args#-tt }" ;; *) a="127.0.0.1 $args" ;; esac
	xl=$(($(wc -l < "$fx/xak.log") + 1)); ol=$(($(wc -l < "$fx/oak.log") + 1))
	xo=$(akrun "$xakport" "$a" "$id"); oo=$(akrun "$oakport" "$a" "$id")
	sleep 1
	xg=$(aklines "$fx/xak.log" "$xl"); og=$(aklines "$fx/oak.log" "$ol")
	if [ "$xo" = "$oo" ] && [ "$xg" = "$og" ]; then
		echo "ok: authorized_keys -- $name: $(printf '%s' "$xo" | tr '\n' ' ') ($(printf '%s\n' "$xg" | grep -c .) log lines alike)"
	else
		printf 'x-ssh:\n%s\n%s\nOpenSSH:\n%s\n%s\n' "$xo" "$xg" "$oo" "$og" > "$fx/client.err"
		fail "authorized_keys: $name"
	fi
done <<CASES
$akcases
CASES
# tunnel, not served, lets no one in, where OpenSSH's sshd would
printf 'tunnel="1" %s\n' "$(cat "$fx/ak/a1.pub")" > "$fx/ak_keys"
xo=$(akrun "$xakport" "127.0.0.1 echo in" "$fx/ak/a1")
if [ "$(printf %s "$xo" | tail -1)" = "status 255" ]; then
	echo "ok: authorized_keys -- tunnel, not served, lets no one in"
else
	fail "authorized_keys: tunnel let the key in: $xo"
fi
kill_tree $xakpid
kill $oakpid 2>/dev/null

# revoked keys: an x-ssh server and OpenSSH's sshd with one RevokedKeys
# file, written afresh for each case, a key in authorized_keys and a
# certificate by the user CA; each case run by OpenSSH's client against
# both, the output, the status and the log's key lines compared
mkdir -p "$fx/rk"
ssh-keygen -q -t ed25519 -N '' -C rk -f "$fx/rk/plain"
ssh-keygen -q -t ed25519 -N '' -C rkc -f "$fx/rk/cert"
ssh-keygen -q -s "$fx/uca" -I rkc -n "$user" -z 7 "$fx/rk/cert.pub"
printf 'serial: 5-9\n' > "$fx/rk/serials"
printf 'id: rkc\n' > "$fx/rk/ids"
printf 'hash: %s\n' "$(ssh-keygen -lf "$fx/rk/cert.pub" | cut -d' ' -f2)" > "$fx/rk/hash"
cp "$fx/rk/plain.pub" "$fx/rk/keys"
rkx=$((port + 45))
rko=$((port + 46))
"$X" -l ssh -- sshd -D -e -f /dev/null -h "$fx/certhost" -p "$rkx" -o ListenAddress=127.0.0.1 -o PidFile=none \
	-o AuthorizedKeysFile="$fx/rk/keys" -o TrustedUserCAKeys="$fx/uca.pub" -o RevokedKeys="$fx/rk/list" \
	-o PasswordAuthentication=no -o LogLevel=VERBOSE > "$fx/xrk.log" 2>&1 &
xrkpid=$!
printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/certhost\nAuthorizedKeysFile %s/rk/keys\nTrustedUserCAKeys %s/uca.pub\nRevokedKeys %s/rk/list\nPidFile none\nUsePAM no\nStrictModes no\nPerSourcePenalties no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel VERBOSE\n' \
	"$rko" "$fx" "$fx" "$fx" "$fx" > "$fx/ork_config"
/usr/sbin/sshd -D -e -f "$fx/ork_config" > "$fx/ork.log" 2>&1 &
orkpid=$!
started "$fx/xrk.log" "$rkx"
started "$fx/ork.log" "$rko"
rklines() {
	tail -n "+$2" "$1" | tr -d '\r' \
		| grep -E 'Accepted (key|certificate|publickey)|revoked by file|in revoked keys file|ssh_krl_from_blob' \
		| sed 's/ port [0-9]*//'
}
# NAME|the list: files' public lines, !text, k:ssh-keygen -k's arguments, or
# ~ for a KRL cut short|the identity
rkcases="none listed|$fx/oca.pub|plain
the key listed|$fx/rk/plain.pub|plain
another listed, the certificate in|$fx/rk/plain.pub|cert
the certificate's key listed|$fx/rk/cert.pub|cert
the certificate's CA listed|$fx/uca.pub|cert
the list missing|-|plain
a line not a key|!not a key|plain
a KRL naming the key|k:$fx/rk/plain.pub|plain
a KRL naming another, the certificate in|k:$fx/oca.pub|cert
a KRL revoking the certificate's serial|k:-s $fx/uca.pub $fx/rk/serials|cert
a KRL revoking its key id under any CA|k:-s none $fx/rk/ids|cert
a KRL revoking the certificate's key by hash|k:$fx/rk/hash|cert
a KRL naming the certificate's CA|k:$fx/uca.pub|cert
a KRL cut short|~|plain"
while IFS='|' read -r name list id; do
	case $list in
		-) rm -f "$fx/rk/list" ;;
		!*) printf '# revoked\n%s\n' "${list#!}" > "$fx/rk/list" ;;
		k:*) # shellcheck disable=SC2086
			ssh-keygen -q -k -f "$fx/rk/list" ${list#k:} ;;
		'~') printf 'SSHKRL\n\000\000\000\000\001' > "$fx/rk/list" ;;
		*) { echo '# revoked'; cut -d' ' -f1-2 "$list"; } > "$fx/rk/list" ;;
	esac
	xl=$(($(wc -l < "$fx/xrk.log") + 1)); ol=$(($(wc -l < "$fx/ork.log") + 1))
	xo=$(akrun "$rkx" "127.0.0.1 echo in" "$fx/rk/$id"); oo=$(akrun "$rko" "127.0.0.1 echo in" "$fx/rk/$id")
	sleep 1
	xg=$(rklines "$fx/xrk.log" "$xl" | sed "s|$fx|FX|g"); og=$(rklines "$fx/ork.log" "$ol" | sed "s|$fx|FX|g")
	if [ "$xo" = "$oo" ] && [ "$xg" = "$og" ]; then
		echo "ok: revoked keys -- $name: $(printf '%s' "$xo" | tr '\n' ' ') ($(printf '%s\n' "$xg" | grep -c .) log lines alike)"
	else
		printf 'x-ssh:\n%s\n%s\nOpenSSH:\n%s\n%s\n' "$xo" "$xg" "$oo" "$og" > "$fx/client.err"
		fail "revoked keys: $name"
	fi
done <<CASES
$rkcases
CASES
kill_tree $xrkpid
kill $orkpid 2>/dev/null

# authorized principals: x-ssh servers and OpenSSH's sshd trusting the
# user CA, with no authorized keys: one pair reading
# AuthorizedPrincipalsFile, written afresh for each case, one running
# AuthorizedPrincipalsCommand, a link chosen for each case to /bin/sh
# and the script it runs, and one whose AuthorizedPrincipalsCommandUser
# is no one; each case run by OpenSSH's client against both, the output,
# the status, the log's certificate and principals lines and what the
# command was given compared
mkdir -p "$fx/ap"
fxr=$(cd "$fx" && pwd -P)
ssh-keygen -q -t ed25519 -N '' -C p1 -f "$fx/ap/p1"
ssh-keygen -q -s "$fx/uca" -I p1 -n ops,dev -z 11 "$fx/ap/p1.pub"
ssh-keygen -q -t ed25519 -N '' -C p2 -f "$fx/ap/p2"
ssh-keygen -q -s "$fx/uca" -I p2 -n "$user" -z 12 "$fx/ap/p2.pub"
ssh-keygen -q -t ed25519 -N '' -C p3 -f "$fx/ap/p3"
ssh-keygen -q -s "$fx/uca" -I p3 -n ops -O force-command='echo cert' "$fx/ap/p3.pub"
printf '#!/bin/sh\n{ printf "%%s\\n" "$*"; env | cut -d= -f1 | sort | tr "\\n" " "; echo; printf "%%s|%%s|%%s|%%s|%%s\\n" "$PATH" "$USER" "$LOGNAME" "$HOME" "${LANG-}"; } >> %s/ap/args\ncat %s/ap/out\nexit "$(cat %s/ap/status)"\n' \
	"$fx" "$fx" "$fx" > "$fx/ap/cmd"
chmod +x "$fx/ap/cmd"
ln -sfn /bin/sh "$fx/ap/run"
apcmd="$fx/ap/run $fx/ap/cmd %u %i %s %t %T %f %F %U %h %k %K"
apfx=$((port + 47)); apfo=$((port + 48))
apcx=$((port + 49)); apco=$((port + 50))
apnx=$((port + 51)); apno=$((port + 52))
apserve() {
	p=$1; shift
	"$X" -l ssh -- sshd -D -e -f /dev/null -h "$fx/certhost" -p "$p" -o ListenAddress=127.0.0.1 -o PidFile=none \
		-o AuthorizedKeysFile=none -o PasswordAuthentication=no -o TrustedUserCAKeys="$fx/uca.pub" -o LogLevel=VERBOSE "$@" \
		> "$fx/x$p.log" 2>&1 &
}
apserve "$apfx" -o AuthorizedPrincipalsFile="$fx/ap/%u"; apfxpid=$!
apserve "$apcx" -o AuthorizedPrincipalsCommand="$apcmd" -o AuthorizedPrincipalsCommandUser=%u; apcxpid=$!
apserve "$apnx" -o AuthorizedPrincipalsCommand="$apcmd" -o AuthorizedPrincipalsCommandUser=x-ssh-no-such-user; apnxpid=$!
for p in "$apfo" "$apco" "$apno"; do
	printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/certhost\nTrustedUserCAKeys %s/uca.pub\nAuthorizedKeysFile none\nPidFile none\nUsePAM no\nStrictModes no\nPerSourcePenalties no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel VERBOSE\n' \
		"$p" "$fx" "$fx" > "$fx/o$p.conf"
done
printf 'AuthorizedPrincipalsFile %s/ap/%%u\n' "$fx" >> "$fx/o$apfo.conf"
printf 'AuthorizedPrincipalsCommand %s\nAuthorizedPrincipalsCommandUser %%u\n' "$apcmd" >> "$fx/o$apco.conf"
printf 'AuthorizedPrincipalsCommand %s\nAuthorizedPrincipalsCommandUser x-ssh-no-such-user\n' "$apcmd" >> "$fx/o$apno.conf"
apopids=
for p in "$apfo" "$apco" "$apno"; do
	/usr/sbin/sshd -D -e -f "$fx/o$p.conf" > "$fx/o$p.log" 2>&1 &
	apopids="$apopids $!"
done
for p in "$apfx" "$apcx" "$apnx"; do started "$fx/x$p.log" "$p"; done
for p in "$apfo" "$apco" "$apno"; do started "$fx/o$p.log" "$p"; done
# a log's certificate and principals lines from a line on, cut where
# 10.5p1 cuts a line on standard error, 1021 bytes (master, after
# 4a2b51b7b1, keeps the 1023 its log buffer holds, as x-ssh does), ports
# and paths taken out
aplines() {
	tail -n "+$2" "$1" | tr -d '\r' \
		| grep -E 'Refusing certificate|Accepted certificate|Accepted publickey|Authentication tried|authorized principals|AuthorizedPrincipalsCommand|principals:' \
		| cut -c1-1021 \
		| sed -e 's/ port [0-9]*//' -e "s|$fxr|FX|g" -e "s|$fx|FX|g"
}
# one case through an x-ssh server and OpenSSH's: compared, as NAME
apcase() {
	xl=$(($(wc -l < "$fx/x$1.log") + 1)); ol=$(($(wc -l < "$fx/o$2.log") + 1))
	: > "$fx/ap/args"
	xo=$(akrun "$1" "$4" "$fx/ap/$5"); xa=$(cat "$fx/ap/args")
	: > "$fx/ap/args"
	oo=$(akrun "$2" "$4" "$fx/ap/$5"); oa=$(cat "$fx/ap/args")
	sleep 1
	xg=$(aplines "$fx/x$1.log" "$xl"); og=$(aplines "$fx/o$2.log" "$ol")
	if [ "$xo" = "$oo" ] && [ "$xg" = "$og" ] && [ "$xa" = "$oa" ]; then
		echo "ok: principals -- $3: $(printf '%s' "$xo" | tr '\n' ' ') ($(printf '%s\n' "$xg" | grep -c .) log lines alike$([ -n "$xa" ] && echo ", the command given the same"))"
	else
		printf 'x-ssh:\n%s\n%s\n%s\nOpenSSH:\n%s\n%s\n%s\n' "$xo" "$xg" "$xa" "$oo" "$og" "$oa" > "$fx/client.err"
		fail "principals: $3"
	fi
}
case_args() {
	case $1 in -tt*) echo "-tt 127.0.0.1 ${1#-tt }" ;; *) echo "127.0.0.1 $1" ;; esac
}
# NAME|the file: its lines, - for none, / a directory, %LINES unreadable|the certificate|the client's arguments
apfcases="a principal listed|ops|p1|echo in
none listed|nobody|p1|echo in
the user's own name, not listed|ops|p2|echo in
a comment, then from= taking the client|# ops^  from=\"127.0.0.1\" dev  # dev|p1|echo in
from= refusing the client|from=\"10.0.0.0/8\" ops|p1|echo in
a line whose options do not read, then one|nope ops^ops|p1|echo in
command= forced|command=\"echo line\" ops|p1|echo asked
command= against the certificate's force-command|command=\"echo line\" ops|p3|echo asked
the certificate's force-command, the line's none|ops|p3|echo asked
no-pty|no-pty ops|p1|-tt tty
cert-authority, out of place|cert-authority ops|p1|echo in
expiry-time past|expiry-time=\"20200101\" ops|p1|echo in
the file missing|-|p1|echo in
a directory|/|p1|echo in
the file unreadable|%ops|p1|echo in"
while IFS='|' read -r name lines cert args; do
	f="$fx/ap/$user"
	rm -rf "$f"
	case $lines in
		-) ;;
		/) mkdir "$f" ;;
		%*) printf '%s\n' "${lines#%}" > "$f"; chmod 000 "$f" ;;
		*) printf '%s\n' "$lines" | tr '^' '\n' > "$f" ;;
	esac
	apcase "$apfx" "$apfo" "AuthorizedPrincipalsFile, $name" "$(case_args "$args")" "$cert"
	chmod 600 "$f" 2>/dev/null
done <<CASES
$apfcases
CASES
rm -rf "$fx/ap/$user"
# NAME|its output|its exit status|where the link points|the certificate|the client's arguments
apccases="a principal printed|ops|0|/bin/sh|p1|echo in
none printed|nobody|0|/bin/sh|p1|echo in
the user's own name, not printed|ops|0|/bin/sh|p2|echo in
options printed|command=\"echo line\" ops|0|/bin/sh|p1|echo asked
an exit status of 1|ops|1|/bin/sh|p1|echo in
a command root does not own|ops|0|$fx/ap/cmd|p1|echo in
a command missing|ops|0|$fx/ap/none|p1|echo in"
while IFS='|' read -r name out st to cert args; do
	printf '%s\n' "$out" > "$fx/ap/out"
	echo "$st" > "$fx/ap/status"
	ln -sfn "$to" "$fx/ap/run"
	apcase "$apcx" "$apco" "AuthorizedPrincipalsCommand, $name" "$(case_args "$args")" "$cert"
done <<CASES
$apccases
CASES
printf 'ops\n' > "$fx/ap/out"; echo 0 > "$fx/ap/status"; ln -sfn /bin/sh "$fx/ap/run"
apcase "$apnx" "$apno" "AuthorizedPrincipalsCommandUser no one" "127.0.0.1 echo in" p1
for p in $apfxpid $apcxpid $apnxpid; do kill_tree "$p"; done
# shellcheck disable=SC2086
kill $apopids 2>/dev/null

# keys command: AuthorizedKeysCommand through x-ssh servers and OpenSSH's
# sshd, no authorized_keys file: what the client got, the log's lines and
# what the command was given, compared; its standard error is the
# server's, so a line it writes there is in both logs
ssh-keygen -q -t ed25519 -N '' -C kc -f "$fx/ap/kc"
ssh-keygen -q -t ed25519 -N '' -C other -f "$fx/ap/ko"
kcpub=$(cut -d' ' -f1-2 "$fx/ap/kc.pub"); kopub=$(cut -d' ' -f1-2 "$fx/ap/ko.pub"); ucapub=$(cut -d' ' -f1-2 "$fx/uca.pub")
printf '#!/bin/sh\n{ printf "%%s\\n" "$*"; env | cut -d= -f1 | sort | tr "\\n" " "; echo; } >> %s/ap/args\necho "AuthorizedKeysCommand wrote this to standard error" >&2\ncat %s/ap/out\nexit "$(cat %s/ap/status)"\n' \
	"$fx" "$fx" "$fx" > "$fx/ap/kcmd"
chmod +x "$fx/ap/kcmd"
kcmd="$fx/ap/run $fx/ap/kcmd %u %t %f %U %h %k %%"
kcx=$((port + 53)); kco=$((port + 54))
kfx=$((port + 55)); kfo=$((port + 56))
knx=$((port + 57)); kno=$((port + 58))
apserve "$kcx" -o AuthorizedKeysCommand="$kcmd" -o AuthorizedKeysCommandUser=%u; kcxpid=$!
apserve "$kfx" -o AuthorizedKeysCommand=/usr/bin/false -o AuthorizedKeysCommandUser="$user"; kfxpid=$!
apserve "$knx" -o AuthorizedKeysCommand="$kcmd" -o AuthorizedKeysCommandUser=x-ssh-no-such-user; knxpid=$!
for p in "$kco" "$kfo" "$kno"; do
	printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/certhost\nTrustedUserCAKeys %s/uca.pub\nAuthorizedKeysFile none\nPidFile none\nUsePAM no\nStrictModes no\nPerSourcePenalties no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel VERBOSE\n' \
		"$p" "$fx" "$fx" > "$fx/o$p.conf"
done
printf 'AuthorizedKeysCommand %s\nAuthorizedKeysCommandUser %%u\n' "$kcmd" >> "$fx/o$kco.conf"
printf 'AuthorizedKeysCommand /usr/bin/false\nAuthorizedKeysCommandUser %s\n' "$user" >> "$fx/o$kfo.conf"
printf 'AuthorizedKeysCommand %s\nAuthorizedKeysCommandUser x-ssh-no-such-user\n' "$kcmd" >> "$fx/o$kno.conf"
kopids=
for p in "$kco" "$kfo" "$kno"; do
	/usr/sbin/sshd -D -e -f "$fx/o$p.conf" > "$fx/o$p.log" 2>&1 &
	kopids="$kopids $!"
done
for p in "$kcx" "$kfx" "$knx"; do started "$fx/x$p.log" "$p"; done
for p in "$kco" "$kfo" "$kno"; do started "$fx/o$p.log" "$p"; done
kclines() {
	tail -n "+$2" "$1" | tr -d '\r' \
		| grep -E 'Refusing certificate|Accepted certificate|Accepted key|Accepted publickey|Authentication tried|AuthorizedKeysCommand|Refused by|key option' \
		| cut -c1-1021 \
		| sed -e 's/ port [0-9]*//' -e "s|$fxr|FX|g" -e "s|$fx|FX|g"
}
kccase() {
	xl=$(($(wc -l < "$fx/x$1.log") + 1)); ol=$(($(wc -l < "$fx/o$2.log") + 1))
	: > "$fx/ap/args"
	xo=$(akrun "$1" "$4" "$fx/ap/$5"); xa=$(cat "$fx/ap/args")
	: > "$fx/ap/args"
	oo=$(akrun "$2" "$4" "$fx/ap/$5"); oa=$(cat "$fx/ap/args")
	sleep 1
	xg=$(kclines "$fx/x$1.log" "$xl"); og=$(kclines "$fx/o$2.log" "$ol")
	if [ "$xo" = "$oo" ] && [ "$xg" = "$og" ] && [ "$xa" = "$oa" ]; then
		echo "ok: keys command -- $3: $(printf '%s' "$xo" | tr '\n' ' ') ($(printf '%s\n' "$xg" | grep -c .) log lines alike$([ -n "$xa" ] && echo ", the command given the same"))"
	else
		printf 'x-ssh:\n%s\n%s\n%s\nOpenSSH:\n%s\n%s\n%s\n' "$xo" "$xg" "$xa" "$oo" "$og" "$oa" > "$fx/client.err"
		fail "keys command: $3"
	fi
}
# NAME|its output, ^ between lines|its exit status|where the link points|the key|the client's arguments
kccases="the key printed|$kcpub|0|/bin/sh|kc|echo in
another key printed|$kopub|0|/bin/sh|kc|echo in
nothing printed||0|/bin/sh|kc|echo in
a comment and another key, then the key|# keys^$kopub^$kcpub|0|/bin/sh|kc|echo in
command= forced|command=\"echo line\" $kcpub|0|/bin/sh|kc|echo asked
from= refusing the client|from=\"10.0.0.0/8\" $kcpub|0|/bin/sh|kc|echo in
options that do not read|nope $kcpub|0|/bin/sh|kc|echo in
no-pty|no-pty $kcpub|0|/bin/sh|kc|-tt tty
a cert-authority line taking a certificate|cert-authority,principals=\"ops\" $ucapub|0|/bin/sh|p1|echo in
an exit status of 1|$kcpub|1|/bin/sh|kc|echo in
a command root does not own|$kcpub|0|$fx/ap/kcmd|kc|echo in
a command missing|$kcpub|0|$fx/ap/none|kc|echo in"
while IFS='|' read -r name out st to key args; do
	printf '%s\n' "$out" | tr '^' '\n' > "$fx/ap/out"
	echo "$st" > "$fx/ap/status"
	ln -sfn "$to" "$fx/ap/run"
	kccase "$kcx" "$kco" "$name" "$(case_args "$args")" "$key"
done <<CASES
$kccases
CASES
printf '%s\n' "$kcpub" > "$fx/ap/out"; echo 0 > "$fx/ap/status"; ln -sfn /bin/sh "$fx/ap/run"
kccase "$kfx" "$kfo" "no arguments: the user's name its one" "127.0.0.1 echo in" kc
kccase "$knx" "$kno" "AuthorizedKeysCommandUser no one" "127.0.0.1 echo in" kc
for p in $kcxpid $kfxpid $knxpid; do kill_tree "$p"; done
# shellcheck disable=SC2086
kill $kopids 2>/dev/null

# access: AllowUsers, DenyUsers, AllowGroups, DenyGroups and ForceCommand,
# a pair of servers for each case, an x-ssh one and OpenSSH's sshd, each
# given the case's lines and an authorized_keys file: what the client got
# and the log's lines compared
grp=$(id -gn)
kcline=$(cat "$fx/ap/kc.pub")
aclines() {
	tail -n "+$2" "$1" | tr -d '\r' \
		| grep -E 'not allowed|Invalid user|Accepted publickey|subsystem request for' \
		| sed -e 's/ port [0-9]*//' -e "s|$fxr|FX|g" -e "s|$fx|FX|g"
}
# NAME|the case's lines, ^ between them|the authorized_keys line, - the key alone|the client's arguments
accases="AllowUsers naming the user|AllowUsers $user|-|echo in
AllowUsers naming others|AllowUsers nobody x$user|-|echo in
AllowUsers a pattern|AllowUsers ${user%?}*|-|echo in
AllowUsers the user at the client's address|AllowUsers $user@127.0.0.1|-|echo in
AllowUsers the user at another network|AllowUsers $user@10.0.0.0/8|-|echo in
AllowUsers the user, the client's address negated|AllowUsers $user@!127.0.0.1,*|-|echo in
DenyUsers naming the user|DenyUsers $user|-|echo in
DenyUsers naming another, AllowUsers over two lines|DenyUsers nobody^AllowUsers nobody^AllowUsers $user|-|echo in
DenyUsers ahead of AllowUsers|AllowUsers $user^DenyUsers $user|-|echo in
AllowGroups the user's group|AllowGroups $grp|-|echo in
AllowGroups another|AllowGroups x-ssh-no-such-group|-|echo in
AllowGroups !group,*, one name and not a list|AllowGroups !$grp,*|-|echo in
DenyGroups the user's group|DenyGroups $grp|-|echo in
DenyGroups another, AllowGroups a pattern|DenyGroups x-ssh-no-such-group^AllowGroups ${grp%?}*|-|echo in
ForceCommand|ForceCommand echo forced|-|echo asked
ForceCommand, the command asked in SSH_ORIGINAL_COMMAND|ForceCommand echo \"was \$SSH_ORIGINAL_COMMAND\"|-|echo asked
ForceCommand over a key's command=|ForceCommand echo config|command=\"echo key\" $kcline|echo asked
ForceCommand none|ForceCommand none|-|echo asked
ForceCommand internal-sftp, a command asked|ForceCommand internal-sftp|-|echo asked
ForceCommand internal-sftp, a subsystem asked|Subsystem sftp /usr/libexec/sftp-server^ForceCommand internal-sftp|-|-s sftp"
acx=$((port + 59))
while IFS='|' read -r name lines ak args; do
	aco=$((acx + 1))
	if [ "$ak" = - ]; then printf '%s\n' "$kcline" > "$fx/ap/acak"; else printf '%s\n' "$ak" > "$fx/ap/acak"; fi
	printf '%s\n' "$lines" | tr '^' '\n' > "$fx/ap/ac.conf"
	"$X" -l ssh -- sshd -D -e -f "$fx/ap/ac.conf" -h "$fx/certhost" -p "$acx" -o ListenAddress=127.0.0.1 -o PidFile=none \
		-o AuthorizedKeysFile="$fx/ap/acak" -o PasswordAuthentication=no -o LogLevel=VERBOSE > "$fx/x$acx.log" 2>&1 &
	acxpid=$!
	{ printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/certhost\nAuthorizedKeysFile %s/ap/acak\nPidFile none\nUsePAM no\nStrictModes no\nPerSourcePenalties no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nLogLevel VERBOSE\n' \
		"$aco" "$fx" "$fx"; cat "$fx/ap/ac.conf"; } > "$fx/o$aco.conf"
	/usr/sbin/sshd -D -e -f "$fx/o$aco.conf" > "$fx/o$aco.log" 2>&1 &
	acopid=$!
	started "$fx/x$acx.log" "$acx"; started "$fx/o$aco.log" "$aco"
	case $args in -s*) a="-s 127.0.0.1 ${args#-s }" ;; *) a=$(case_args "$args") ;; esac
	xo=$(akrun "$acx" "$a" "$fx/ap/kc"); oo=$(akrun "$aco" "$a" "$fx/ap/kc")
	sleep 1
	xg=$(aclines "$fx/x$acx.log" 1); og=$(aclines "$fx/o$aco.log" 1)
	kill_tree "$acxpid"; kill "$acopid" 2>/dev/null; acxpid=; acopid=
	if [ "$xo" = "$oo" ] && [ "$xg" = "$og" ]; then
		echo "ok: access -- $name: $(printf '%s' "$xo" | tr '\n' ' ') ($(printf '%s\n' "$xg" | grep -c .) log lines alike)"
	else
		printf 'x-ssh:\n%s\n%s\nOpenSSH:\n%s\n%s\n' "$xo" "$xg" "$oo" "$og" > "$fx/client.err"
		fail "access: $name"
	fi
	acx=$((acx + 2))
done <<CASES
$accases
CASES

# ssh-keygen -s: x-ssh's and OpenSSH's sign the same keys with the same
# arguments, under one time zone: what each says, its status, and what
# OpenSSH's ssh-keygen -L reads of each certificate, compared; then a
# certificate x-ssh made lets its user into OpenSSH's sshd
ssh-keygen -q -t rsa -b 2048 -N '' -C rsa-ca -f "$fx/rca"
ssh-keygen -q -t ecdsa -N '' -C ecdsa-user -f "$fx/kgk"
ssh-keygen -q -t ed25519 -N '' -C second -f "$fx/kgl"
# NAME|the CA|ssh-keygen's arguments before the keys|the keys
kgcases="user|uca|-I id -n jon,alice|k.pub
options|uca|-I opts -n jon -z 7 -O clear -O permit-pty -O force-command=/bin/true -O source-address=127.0.0.0/8 -O extension:z@example.com=1 -O verify-required|k.pub
host|uca|-h -I hosts -n host.example.com,*.example.com -V 20260101:20270101 -z +3|k.pub l.pub
times|uca|-I times -n jon -V always:20300101123000|k.pub
utc|uca|-I utc -n jon -V 20260101Z:forever|k.pub
RSA CA|rca|-I rsa -n jon|k.pub
no principals|uca|-I none|k.pub
bad option|uca|-I bad -n jon -O bogus|k.pub
bad validity|uca|-I bad -n jon -V 20261301:forever|k.pub
no key id|uca|-n jon|k.pub"
i=0
while IFS='|' read -r name ca args keys; do
	i=$((i + 1))
	for who in x o; do
		d="$fx/kg/$who$i"
		mkdir -p "$d"
		cp "$fx/kgk.pub" "$d/k.pub"; cp "$fx/kgl.pub" "$d/l.pub"
		if [ $who = x ]; then kg="$X -l ssh -- ssh-keygen"; else kg=ssh-keygen; fi
		# shellcheck disable=SC2086
		(cd "$d" && TZ=America/Toronto $kg -s "$fx/$ca" $args $keys) < /dev/null > "$d.said" 2>&1
		echo "status $?" >> "$d.said"
		for c in "$d"/*-cert.pub; do
			[ -f "$c" ] || continue
			(cd "$d" && TZ=America/Toronto ssh-keygen -L -f "${c##*/}") >> "$d.said" 2>&1
			cut -d' ' -f3- "$c" >> "$d.said"
		done
	done
	xo=$(tr -d '\r' < "$fx/kg/x$i.said" | sed "s|$fx/kg/x$i|D|g")
	oo=$(tr -d '\r' < "$fx/kg/o$i.said" | sed "s|$fx/kg/o$i|D|g")
	if [ "$xo" = "$oo" ]; then
		echo "ok: certificates -- ssh-keygen -s, $name: $(printf '%s' "$xo" | head -1)"
	else
		printf 'x-ssh:\n%s\nOpenSSH:\n%s\n' "$xo" "$oo" > "$fx/client.err"
		fail "certificates: ssh-keygen -s, $name"
	fi
done <<CASES
$kgcases
CASES
# x-ssh's certificate for an Ed25519 user key, into OpenSSH's sshd
ssh-keygen -q -t ed25519 -N '' -C made -f "$fx/made"
"$X" -l ssh -- ssh-keygen -q -s "$fx/uca" -I made -n "$user" "$fx/made.pub" > "$fx/client.err" 2>&1
ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
	-o IdentitiesOnly=yes -o IdentityAgent=none -i "$fx/made" -p "$cport" -l "$user" 127.0.0.1 'echo in' < /dev/null > "$fx/cert.out" 2>> "$fx/client.err"
if [ "$(cat "$fx/cert.out")" = in ] && grep -q "Accepted publickey for $user .* ID made (serial 0) CA ED25519" "$fx/ocert.log"; then
	echo "ok: certificates -- a certificate x-ssh's ssh-keygen made lets its user into OpenSSH's sshd"
else
	tail -5 "$fx/ocert.log" >> "$fx/client.err"
	fail "certificates: x-ssh's certificate into OpenSSH's sshd"
fi
kill_tree $xcertpid
kill $ocertpid 2>/dev/null

# test: -t passes this configuration, and refuses one with ChrootDirectory
sshd -t > "$fx/test.out" 2>&1
good=$?
sshd -t -o ChrootDirectory=/var/empty > "$fx/test.bad" 2>&1
bad=$?
if [ "$good" = 0 ] && [ "$bad" = 255 ] && grep -q 'chrootdirectory is not served' "$fx/test.bad"; then
	echo "ok: test -- -t passes a sound configuration and refuses ChrootDirectory"
else
	fail "test: -t gave $good, with ChrootDirectory $bad"; cat "$fx/test.out" "$fx/test.bad" >&2
fi

# strict violations: a client that offers a strict key exchange and
# breaks it with an IGNORE, before its KEXINIT and after, given up by
# this server as OpenSSH's sshd gives it up -- the DISCONNECT sent and the
# line logged, its port aside
peerx="$(cd "$(dirname "$0")" && pwd)/strict-peer.x"
svx=$((port + 110))
for when in before after; do
	svo=$((svx + 1))
	"$X" -l ssh -- sshd -D -e -f /dev/null -h "$fx/certhost" -p "$svx" -o ListenAddress=127.0.0.1 -o PidFile=none \
		-o AuthorizedKeysFile=none > "$fx/sv$svx.log" 2>&1 &
	svxpid=$!
	printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/certhost\nAuthorizedKeysFile none\nPidFile none\nUsePAM no\nPerSourcePenalties no\n' \
		"$svo" "$fx" > "$fx/sv$svo.conf"
	/usr/sbin/sshd -D -e -f "$fx/sv$svo.conf" > "$fx/sv$svo.log" 2>&1 &
	svopid=$!
	started "$fx/sv$svx.log" "$svx"; started "$fx/sv$svo.log" "$svo"
	xo=$(STRICT_ROLE=client STRICT_PORT=$svx STRICT_WHEN=$when "$X" -q -l ssh -f "$peerx" 2>> "$fx/client.err")
	oo=$(STRICT_ROLE=client STRICT_PORT=$svo STRICT_WHEN=$when "$X" -q -l ssh -f "$peerx" 2>> "$fx/client.err")
	sleep 1
	xg=$(tr -d '\r' < "$fx/sv$svx.log" | grep '^Disconnecting' | sed 's/ port [0-9]*:/ port P:/')
	og=$(tr -d '\r' < "$fx/sv$svo.log" | grep '^Disconnecting' | sed 's/ port [0-9]*:/ port P:/')
	kill_tree "$svxpid"; kill "$svopid" 2>/dev/null; svxpid=; svopid=
	if [ -n "$xg" ] && [ "$xo" = "$oo" ] && [ "$xg" = "$og" ]; then
		echo "ok: strict violations -- an IGNORE $when KEXINIT: $(printf '%s' "$xg")"
	else
		fail "strict violations: an IGNORE $when KEXINIT: x-ssh sent '$xo' and logged '$xg', OpenSSH '$oo' and '$og'"
	fi
	svx=$((svx + 2))
done

# sealed: a host key under a passphrase refused as OpenSSH's sshd refuses
# it, in its words and with its status (its log ends a line CR LF on
# standard error, x-ssh's LF)
ssh-keygen -q -t ed25519 -N 'host sealed' -f "$fx/sealedhost"
"$X" -l ssh -- sshd -t -f /dev/null -h "$fx/sealedhost" > "$fx/sealed.ours" 2>&1; s=$?
ours="$(tr -d '\r' < "$fx/sealed.ours") status $s"
/usr/sbin/sshd -t -f /dev/null -h "$fx/sealedhost" > "$fx/sealed.theirs" 2>&1; s=$?
theirs="$(tr -d '\r' < "$fx/sealed.theirs") status $s"
if [ -n "$ours" ] && [ "$ours" = "$theirs" ]; then
	echo "ok: sealed -- a host key under a passphrase is refused as OpenSSH's sshd refuses it"
else
	fail "sealed: x-ssh said '$ours', OpenSSH '$theirs'"
fi

# empty: a keyword with nothing after it refused, its name as written,
# in OpenSSH's words and with its status
printf 'Port 22\nAllowUsers\nFrobNicate=\nForceCommand  \n' > "$fx/empty.conf"
norm() { tr -d '\r' | sed -e 's|^.*line \([0-9]*\): |line \1: |' -e 's|^.*: terminating|terminating|'; }
"$X" -l ssh -- sshd -t -f "$fx/empty.conf" -h "$fx/hostkey" > "$fx/empty.ours" 2>&1; s=$?
ours="$(norm < "$fx/empty.ours") status $s"
/usr/sbin/sshd -t -f "$fx/empty.conf" -h "$fx/hostkey" > "$fx/empty.theirs" 2>&1; s=$?
theirs="$(norm < "$fx/empty.theirs") status $s"
if [ -n "$ours" ] && [ "$ours" = "$theirs" ]; then
	echo "ok: empty -- a keyword with no argument is refused as OpenSSH's sshd refuses it"
else
	fail "empty: x-ssh said '$ours', OpenSSH '$theirs'"
fi

# background: ssh-keygen -A making the host keys under a prefix, a server
# without -D returning at once with its PidFile written, serving dbclient
bport=$((port + 1))
mkdir -p "$fx/root/etc/ssh"
"$X" -l ssh -- ssh-keygen -A -f "$fx/root" > "$fx/keygen.out" 2>&1
"$X" -l ssh -- sshd -f /dev/null -h "$fx/root/etc/ssh/ssh_host_rsa_key" -h "$fx/root/etc/ssh/ssh_host_ecdsa_key" -h "$fx/root/etc/ssh/ssh_host_ed25519_key" -o ListenAddress=127.0.0.1 -p "$bport" \
	-o AuthorizedKeysFile="$fx/authorized_keys" -o PidFile="$fx/pid" > "$fx/bg.log" 2>&1
status=$?
i=0
while [ ! -s "$fx/pid" ] && [ $i -lt 600 ]; do i=$((i + 1)); sleep 1; done
bgpid=$(cat "$fx/pid" 2>/dev/null)
out=$("$db/dbclient" -y -y -p "$bport" -i "$fx/dbkey" "$user@127.0.0.1" 'echo from the background; exit 5' < /dev/null 2> "$fx/client.err")
bstatus=$?
if [ "$status" = 0 ] && [ -n "$bgpid" ] && [ "$out" = "from the background" ] && [ "$bstatus" = 5 ] \
	&& grep -q 'ssh-keygen: generating new host keys: RSA ECDSA ED25519 ' "$fx/keygen.out" \
	&& ssh-keygen -l -f "$fx/root/etc/ssh/ssh_host_rsa_key" > /dev/null 2>&1 \
	&& ssh-keygen -l -f "$fx/root/etc/ssh/ssh_host_ecdsa_key" > /dev/null 2>&1 \
	&& ssh-keygen -l -f "$fx/root/etc/ssh/ssh_host_ed25519_key" > /dev/null 2>&1; then
	echo "ok: background -- ssh-keygen -A made the keys; the server returned at once, wrote its pid and served"
else
	fail "background: status $status, pid '$bgpid', output '$out' status $bstatus"
	cat "$fx/keygen.out" "$fx/bg.log" >&2
fi
kill $bgpid 2>/dev/null

echo "--- the server's log"
cat "$fx/server.log"
exit $failed
