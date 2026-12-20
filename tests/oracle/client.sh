#!/bin/sh
# tests/oracle/client.sh -- x-ssh's client and key tool against Dropbear's
# server and OpenSSH's tools.
#
# Usage: X=/path/to/x sh tests/oracle/client.sh DROPBEAR_DIR [PORT]
#
# DROPBEAR_DIR holds a built Dropbear (dropbear, dropbearkey).  A fixture
# is made in a scratch directory: an ssh-ed25519 host key, an ssh-ed25519
# user key (OpenSSH's ssh-keygen), its public half as authorized_keys.  A
# non-root Dropbear is started on 127.0.0.1:PORT for the run, and through
# it, each checked against what the system's own tools say:
#
#   exec     `echo hi from x-ssh; exit 3` under StrictHostKeyChecking
#            accept-new: the output and the exit status, the host's key
#            recorded in known_hosts; the -v trace printed after
#   hosts    a host not in known_hosts refused in batch mode and under
#            StrictHostKeyChecking yes, a host whose key has changed
#            refused, each status 255 before authentication
#   revoked  a host key an @revoked line or a RevokedHostKeys file
#            names, a list of keys or a KRL, x-ssh's client and OpenSSH's
#            saying the same
#   input    200000 random bytes on the client's standard input, past
#            Dropbear's 24 KB window, through `cksum` on the far side
#   ciphers  AES-CTR with HMAC-SHA2-256 (Dropbear builds without -512 by
#            default), 200000 bytes through `cat` and back
#   keys     a key x-ssh's ssh-keygen makes is read by OpenSSH's with the
#            fingerprint and randomart x-ssh printed and the public line
#            it wrote; x-ssh's -l and -y say what OpenSSH's do of a key
#            OpenSSH made; the made key authenticates the client
#   sealed   a key x-ssh seals under a passphrase opens in OpenSSH's
#            ssh-keygen; x-ssh's -y, -l and -p say what OpenSSH's do of
#            a key OpenSSH sealed; a sealed key authenticates the client,
#            its passphrase by SSH_ASKPASS once the server would take it,
#            and at a terminal under expect after a wrong one
#   host keys  a Dropbear with an RSA host key, then an ECDSA one: each
#            checked and recorded in known_hosts under its type
#   key types  ssh-keygen -l -v on RSA and ECDSA keys, as OpenSSH's
#   identities  ECDSA keys x-ssh makes, P-256, P-384 and P-521, and RSA,
#            read by OpenSSH's ssh-keygen; -y, -l -v and -p of OpenSSH's
#            RSA and ECDSA keys as OpenSSH's; the client authenticated by
#            RSA and ECDSA keys
#   rewrite  ssh-keygen -p turns Dropbear's host key into a file
#            OpenSSH's ssh-keygen reads as the key dropbearkey shows
#   known    ssh-keygen -F and -R on a known_hosts, as OpenSSH's do them
#   krl      ssh-keygen -k and -k -u write the KRLs OpenSSH's write; -Q and
#            -Q -l say what OpenSSH's do; each refusal as OpenSSH's
#   config   ssh -G for a Host block's Hostname, Port and User, as
#            OpenSSH's ssh -G prints them
#   strict violations  a server breaking a strict key exchange (OpenSSH's
#            PROTOCOL 1.9) with an IGNORE, before its KEXINIT and after,
#            given up as OpenSSH's client gives it up
#   empty    a keyword with no argument refused, an unheld Host block's
#            too, as OpenSSH's ssh refuses it
#   forward  -N -L: a local port carried through the Dropbear to its own
#            ssh port, two connections in turn reading its version line
#   remote   -N -R: the Dropbear listens, its connections come here and
#            reach its own ssh port, two in turn reading its version line
#   dynamic  -N -D: a SOCKS proxy here, nc asking it by SOCKS 5 and SOCKS
#            4 for the Dropbear's ssh port, each reading its version line
#   rdynamic -N -R port: the Dropbear listens and this client serves its
#            connections' SOCKS, 5 and 4, for the Dropbear's ssh port;
#            the same port by another name, which PermitRemoteOpen
#            denies, reads nothing
#   proxies  ProxyCommand through nc; -J through two hops of the Dropbear,
#            each hop x-ssh as `ssh` on the path with -F's file
#   flags    -b from the loopback; -E's file holding a refused
#            connection's message; -f returning before its command ends;
#            KnownHostsCommand vouching for a host no file knows
#   stdio    -W: the Dropbear's own version line carried to standard output
#   idle     -N with ChannelTimeout global=2 ends on the client's own clock
#   git      `git clone` of a repository behind the Dropbear, with x-ssh
#            as git's ssh, given OpenSSH's options: the clone's HEAD and
#            its fsck
#
# Dropbear, OpenSSH's tools and git are the oracles; this is the live
# test the specs cannot replay, since every exchange has fresh ephemeral
# keys.
set -u
db=${1:?a built Dropbear directory}
port=${2:-22222}
X=${X:-x}
fx=$(mktemp -d "${TMPDIR:-/tmp}/x-ssh-oracle.XXXXXX")
# The launcher pipes the program into the engine, a child of its own,
# so a client's pid is a shell's: the whole tree under it goes.
kill_tree() {
	[ -n "${1:-}" ] || return 0
	for c in $(ps -axo pid,ppid | awk -v p="$1" '$2 == p { print $1 }'); do kill_tree "$c"; done
	kill "$1" 2>/dev/null
}
dbpid=
fwdpid=
trap 'kill $dbpid ${svpid:-} 2>/dev/null; kill_tree $fwdpid; rm -rf "$fx"' EXIT
"$db/dropbearkey" -t ed25519 -f "$fx/hostkey" > /dev/null 2>&1
ssh-keygen -q -t ed25519 -N '' -C x-ssh-oracle -f "$fx/userkey"
cp "$fx/userkey.pub" "$fx/authorized_keys"
"$db/dropbear" -D "$fx" -p "127.0.0.1:$port" -r "$fx/hostkey" -F -s > "$fx/dropbear.log" 2>&1 &
dbpid=$!
sleep 1
user=$(id -un)
# the clients' home, for known_hosts; no user configuration but the test's
home="$fx/home"
mkdir -p "$home"
xssh() { HOME="$home" "$X" -l ssh -- ssh -F none -p "$port" -i "$fx/userkey" -l "$user" "$@"; }
failed=0

fail() {
	echo "FAIL: $1" >&2
	cat "$fx/client.err" >&2
	tail -5 "$fx/dropbear.log" >&2
	failed=1
}

# exec, the host new and accepted: its key must land in known_hosts as
# Dropbear's own hostkey.pub spells it
out=$(xssh -o StrictHostKeyChecking=accept-new -v 127.0.0.1 'echo hi from x-ssh; exit 3' < /dev/null 2> "$fx/client.err")
status=$?
key=$(cut -d' ' -f2 "$fx/hostkey.pub")
line=$(cat "$home/.ssh/known_hosts" 2>/dev/null)
if [ "$out" = "hi from x-ssh" ] && [ "$status" = 3 ] && [ "$line" = "[127.0.0.1]:$port ssh-ed25519 $key" ] \
	&& grep -q "Warning: Permanently added '\[127.0.0.1\]:$port' (ED25519) to the list of known hosts." "$fx/client.err"; then
	echo "ok: exec -- output and exit status through Dropbear, the host's key recorded"
	cat "$fx/client.err"
else
	fail "exec: output '$out' status $status known_hosts '$line'"
fi

# hosts: an unknown host refused in batch mode and under strict checking,
# then a changed key refused
HOME="$fx/nobody" "$X" -l ssh -- ssh -F none -o BatchMode=yes -p "$port" -i "$fx/userkey" -l "$user" 127.0.0.1 true < /dev/null 2> "$fx/client.err"
status=$?
if [ "$status" = 255 ] && grep -qx 'Host key verification failed.' "$fx/client.err"; then
	echo "ok: hosts -- an unknown host is refused in batch mode"
else
	fail "hosts: an unknown host in batch mode gave status $status"
fi
HOME="$fx/nobody" "$X" -l ssh -- ssh -F none -o StrictHostKeyChecking=yes -p "$port" -i "$fx/userkey" -l "$user" 127.0.0.1 true < /dev/null 2> "$fx/client.err"
status=$?
if [ "$status" = 255 ] && grep -q "No ED25519 host key is known for \[127.0.0.1\]:$port and you have requested strict checking." "$fx/client.err"; then
	echo "ok: hosts -- an unknown host is refused under StrictHostKeyChecking yes"
else
	fail "hosts: an unknown host under strict checking gave status $status"
fi
mkdir -p "$fx/changed/.ssh"
printf '[127.0.0.1]:%s ssh-ed25519 %s\n' "$port" "$(cut -d' ' -f2 "$fx/userkey.pub")" > "$fx/changed/.ssh/known_hosts"
HOME="$fx/changed" "$X" -l ssh -- ssh -F none -o StrictHostKeyChecking=no -p "$port" -i "$fx/userkey" -l "$user" 127.0.0.1 true < /dev/null 2> "$fx/client.err"
status=$?
if [ "$status" = 255 ] && grep -q 'REMOTE HOST IDENTIFICATION HAS CHANGED' "$fx/client.err" \
	&& grep -q "Offending ED25519 key in $fx/changed/.ssh/known_hosts:1" "$fx/client.err"; then
	echo "ok: hosts -- a changed key is refused, whatever the policy"
else
	fail "hosts: a changed key gave status $status"
fi

# revoked: the Dropbear's key refused by an @revoked line or a
# RevokedHostKeys file, x-ssh's client and OpenSSH's run with the same
# known_hosts and options: what each says, ports and the post-quantum
# warning aside, and its status
hk=$(cut -d' ' -f1-2 "$fx/hostkey.pub")
other=$(cut -d' ' -f1-2 "$fx/userkey.pub")
mkdir -p "$fx/rev"
printf '%s\n' "$other" > "$fx/rev/other.list"
printf '%s\n' "$hk" > "$fx/rev/host.list"
printf '# a comment\n\nnot a key\n' > "$fx/rev/bad.list"
ssh-keygen -q -k -f "$fx/rev/host.krl" "$fx/rev/host.list"
ssh-keygen -q -k -f "$fx/rev/other.krl" "$fx/rev/other.list"
printf 'hash: %s\n' "$(ssh-keygen -lf "$fx/hostkey.pub" | cut -d' ' -f2)" > "$fx/rev/hash.spec"
ssh-keygen -q -k -f "$fx/rev/hash.krl" "$fx/rev/hash.spec"
printf 'SSHKRL\n\000\000\000\000\001' > "$fx/rev/short.krl"
# NAME|known_hosts lines, %s the host key|ssh's options
revcases="@revoked for the host and port|[127.0.0.1]:$port %s;@revoked [127.0.0.1]:$port %s|-o StrictHostKeyChecking=yes
@revoked by a pattern|[127.0.0.1]:$port %s;@revoked [127.0.0.*]:*,!other %s|-o StrictHostKeyChecking=accept-new
@revoked for another host|[127.0.0.1]:$port %s;@revoked other %s|-o StrictHostKeyChecking=yes
RevokedHostKeys naming the key|[127.0.0.1]:$port %s|-o StrictHostKeyChecking=yes -o RevokedHostKeys=$fx/rev/host.list
RevokedHostKeys naming another|[127.0.0.1]:$port %s|-o StrictHostKeyChecking=yes -o RevokedHostKeys=$fx/rev/other.list
RevokedHostKeys missing|[127.0.0.1]:$port %s|-o StrictHostKeyChecking=yes -o RevokedHostKeys=$fx/rev/missing.list
RevokedHostKeys not reading|[127.0.0.1]:$port %s|-o StrictHostKeyChecking=yes -o RevokedHostKeys=$fx/rev/bad.list
a KRL naming the key|[127.0.0.1]:$port %s|-o StrictHostKeyChecking=yes -o RevokedHostKeys=$fx/rev/host.krl
a KRL naming another|[127.0.0.1]:$port %s|-o StrictHostKeyChecking=yes -o RevokedHostKeys=$fx/rev/other.krl
a KRL revoking the key by hash|[127.0.0.1]:$port %s|-o StrictHostKeyChecking=yes -o RevokedHostKeys=$fx/rev/hash.krl
a KRL cut short|[127.0.0.1]:$port %s|-o StrictHostKeyChecking=yes -o RevokedHostKeys=$fx/rev/short.krl"
while IFS='|' read -r name lines opts; do
	printf '%s\n' "$lines" | tr ';' '\n' | while IFS= read -r l; do printf "$l\n" "$hk"; done > "$fx/rev/known_hosts"
	for who in x o; do
		if [ $who = x ]; then cl="$X -l ssh -- ssh"; else cl=ssh; fi
		# shellcheck disable=SC2086
		HOME="$fx/nobody" $cl -F none -o BatchMode=yes -o UserKnownHostsFile="$fx/rev/known_hosts" -o GlobalKnownHostsFile=/dev/null \
			-o IdentitiesOnly=yes -o IdentityAgent=none $opts -p "$port" -i "$fx/userkey" -l "$user" 127.0.0.1 'echo in' < /dev/null > "$fx/rev/$who.out" 2>&1
		echo "status $?" >> "$fx/rev/$who.out"
		tr -d '\r' < "$fx/rev/$who.out" | grep -v '^\*\*' | sed "s/:$port/:PORT/g" > "$fx/rev/$who.said"
	done
	if cmp -s "$fx/rev/x.said" "$fx/rev/o.said"; then
		echo "ok: revoked -- $name: $(grep -c . "$fx/rev/x.said") lines alike, $(tail -1 "$fx/rev/x.said")"
	else
		{ echo "x-ssh:"; cat "$fx/rev/x.said"; echo "OpenSSH:"; cat "$fx/rev/o.said"; } > "$fx/client.err"
		fail "revoked: $name"
	fi
done <<CASES
$revcases
CASES
# an @revoked line without a port refuses the host on any port, as
# OpenSSH has since 2026-10-30 (upstream d62150ded3), after the 10.5p1
# here, which takes the key
printf '[127.0.0.1]:%s %s\n@revoked 127.0.0.1 %s\n' "$port" "$hk" "$hk" > "$fx/rev/known_hosts"
HOME="$fx/nobody" "$X" -l ssh -- ssh -F none -o BatchMode=yes -o UserKnownHostsFile="$fx/rev/known_hosts" -o GlobalKnownHostsFile=/dev/null \
	-o StrictHostKeyChecking=yes -p "$port" -i "$fx/userkey" -l "$user" 127.0.0.1 'echo in' < /dev/null > "$fx/client.err" 2>&1
status=$?
if [ $status = 255 ] && grep -q "The ED25519 host key for \[127.0.0.1\]:$port is marked as revoked." "$fx/client.err"; then
	echo "ok: revoked -- @revoked for the host on any port refuses it, as OpenSSH since 2026-10-30"
else
	fail "revoked: @revoked without a port gave status $status"
fi

# input
head -c 200000 /dev/urandom > "$fx/input"
want=$(cksum < "$fx/input")
got=$(xssh 127.0.0.1 cksum < "$fx/input" 2> "$fx/client.err")
if [ "$got" = "$want" ]; then
	echo "ok: input -- 200000 bytes of standard input arrive whole ($want)"
else
	fail "input: the far side's cksum '$got', the near side's '$want'"
fi

# ciphers: Dropbear's AES-CTR with each HMAC it serves, 200000 bytes
# through `cat` and back
bad=""
for s in aes128-ctr/hmac-sha2-256 aes256-ctr/hmac-sha2-256; do
	got=$(xssh -c "${s%%/*}" -m "${s#*/}" 127.0.0.1 cat < "$fx/input" 2>> "$fx/client.err" | cksum)
	[ "$got" = "$want" ] || bad="$bad $s"
done
if [ -z "$bad" ]; then
	echo "ok: ciphers -- AES-CTR with HMAC-SHA2-256 carries 200000 bytes both ways"
else
	fail "ciphers:$bad"
fi

# keys: a key x-ssh makes is one OpenSSH reads, with the fingerprint and
# randomart x-ssh printed and the public line it wrote
"$X" -l ssh -- ssh-keygen -t ed25519 -N '' -C made-here -f "$fx/xkey" > "$fx/xkey.out" 2> "$fx/client.err"
status=$?
ours=$(sed -n '/^The key fingerprint is:$/,$p' "$fx/xkey.out" | grep -v '^The key')
theirs=$(ssh-keygen -l -v -f "$fx/xkey" 2>> "$fx/client.err" | sed 's/^256 \(SHA256:[^ ]* made-here\) (ED25519)$/\1/')
pub=$(cat "$fx/xkey.pub" 2>/dev/null)
theirpub=$(ssh-keygen -y -f "$fx/xkey" 2>/dev/null)
if [ "$status" = 0 ] && [ -n "$ours" ] && [ "$ours" = "$theirs" ] && [ "$pub" = "$theirpub" ]; then
	echo "ok: keys -- OpenSSH's ssh-keygen reads the key x-ssh made, its fingerprint and randomart as x-ssh printed"
else
	fail "keys: status $status, x-ssh '$ours', ssh-keygen '$theirs', .pub '$pub' vs '$theirpub'"
fi
ours=$("$X" -l ssh -- ssh-keygen -l -v -f "$fx/userkey" 2> "$fx/client.err"; "$X" -l ssh -- ssh-keygen -y -f "$fx/userkey" 2>> "$fx/client.err")
theirs=$(ssh-keygen -l -v -f "$fx/userkey"; ssh-keygen -y -f "$fx/userkey")
if [ -n "$ours" ] && [ "$ours" = "$theirs" ]; then
	echo "ok: keys -- x-ssh's -l -v and -y say what OpenSSH's do of OpenSSH's key"
else
	fail "keys: x-ssh says '$ours', OpenSSH '$theirs'"
fi
cat "$fx/xkey.pub" >> "$fx/authorized_keys"
out=$(HOME="$home" "$X" -l ssh -- ssh -F none -p "$port" -i "$fx/xkey" -l "$user" 127.0.0.1 'echo made here' < /dev/null 2> "$fx/client.err")
if [ "$out" = "made here" ]; then
	echo "ok: keys -- the key x-ssh made authenticates it"
else
	fail "keys: a client with the key x-ssh made said '$out'"
fi

# sealed: a key x-ssh seals under a passphrase is one OpenSSH's
# ssh-keygen opens under it alone
"$X" -l ssh -- ssh-keygen -q -t ed25519 -N 'sealed here' -C sealed-x -f "$fx/xsealed" > /dev/null 2> "$fx/client.err"
status=$?
theirpub=$(ssh-keygen -y -P 'sealed here' -f "$fx/xsealed" 2>> "$fx/client.err")
wrong=$(ssh-keygen -y -P 'sealed hear' -f "$fx/xsealed" 2>&1)
if [ "$status" = 0 ] && [ -n "$theirpub" ] && [ "$theirpub" = "$(cat "$fx/xsealed.pub")" ] \
	&& [ "$wrong" = "$(printf 'Load key "%s": incorrect passphrase supplied to decrypt private key\r' "$fx/xsealed")" ]; then
	echo "ok: sealed -- OpenSSH's ssh-keygen opens the key x-ssh sealed, under its passphrase alone"
else
	fail "sealed: status $status, ssh-keygen -y '$theirpub', a wrong passphrase '$wrong'"
fi
# x-ssh's -y, -l (no passphrase, with FILE.pub and without) and -p say
# what OpenSSH's do of a key OpenSSH sealed
ssh-keygen -q -t ed25519 -N 'theirs sealed' -C sealed-o -f "$fx/osealed"
keygen_says() {
	k=$1
	shift
	"$@" -y -P 'theirs sealed' -f "$fx/osealed" 2>&1; echo "status $?"
	"$@" -y -P 'theirs seal' -f "$fx/osealed" 2>&1; echo "status $?"
	"$@" -l -f "$fx/osealed" 2>&1; echo "status $?"
	mv "$fx/osealed.pub" "$fx/osealed.pubx"
	"$@" -l -f "$fx/osealed" 2>&1; echo "status $?"
	mv "$fx/osealed.pubx" "$fx/osealed.pub"
	cp "$fx/osealed" "$fx/changed.$k"
	o=$("$@" -p -P 'theirs seal' -N 'changed' -f "$fx/changed.$k" 2>&1); s=$?
	echo "$o" | sed "s|$fx/changed.$k|K|"; echo "status $s"
	"$@" -p -P 'theirs sealed' -N 'changed' -f "$fx/changed.$k" 2>&1; echo "status $?"
	ssh-keygen -y -P changed -f "$fx/changed.$k" 2>&1; echo "status $?"
	"$@" -p -P 'changed' -N '' -f "$fx/changed.$k" 2>&1; echo "status $?"
	ssh-keygen -y -P '' -f "$fx/changed.$k" 2>&1; echo "status $?"
}
ours=$(keygen_says ours "$X" -l ssh -- ssh-keygen < /dev/null)
theirs=$(keygen_says theirs ssh-keygen < /dev/null)
if [ -n "$ours" ] && [ "$ours" = "$theirs" ]; then
	echo "ok: sealed -- x-ssh's -y, -l and -p say what OpenSSH's do of a key OpenSSH sealed"
else
	fail "sealed: x-ssh said
$ours
OpenSSH said
$theirs"
fi
# a sealed key authenticates the client, its passphrase asked of
# SSH_ASKPASS only once the server would take it: the sealed key not in
# authorized_keys is offered first and asks nothing; in batch mode
# nothing is asked and the key is passed over
cat "$fx/xsealed.pub" >> "$fx/authorized_keys"
printf '#!/bin/sh\necho "$1" >> "%s/asked"\necho "sealed here"\n' "$fx" > "$fx/askpass"
chmod +x "$fx/askpass"
out=$(SSH_ASKPASS="$fx/askpass" SSH_ASKPASS_REQUIRE=force HOME="$home" "$X" -l ssh -- ssh -F none -p "$port" \
	-i "$fx/osealed" -i "$fx/xsealed" -l "$user" 127.0.0.1 'echo sealed key' < /dev/null 2> "$fx/client.err")
asked=$(cat "$fx/asked" 2>/dev/null)
rm -f "$fx/asked"
SSH_ASKPASS="$fx/askpass" SSH_ASKPASS_REQUIRE=force HOME="$home" "$X" -l ssh -- ssh -F none -o BatchMode=yes -p "$port" \
	-i "$fx/xsealed" -l "$user" 127.0.0.1 true < /dev/null 2>> "$fx/client.err"
bstatus=$?
if [ "$out" = "sealed key" ] && [ "$asked" = "Enter passphrase for key '$fx/xsealed': " ] && [ "$bstatus" = 255 ] \
	&& [ ! -f "$fx/asked" ]; then
	echo "ok: sealed -- a sealed key authenticates the client, asked for once the server would take it, never in batch mode"
else
	fail "sealed: the client said '$out', asked '$asked', batch status $bstatus"
fi
# and at a terminal, under expect: a wrong passphrase, then the right one
"$X" -l ssh -- ssh-keygen -q -t ed25519 -N 'sealed pw' -C sealed-tty -f "$fx/ttysealed" > /dev/null 2>> "$fx/client.err"
cat "$fx/ttysealed.pub" >> "$fx/authorized_keys"
if expect "$(dirname "$0")/../linux/passphrase.exp" "$port" "$fx/ttysealed" "$user" "$home" > "$fx/passphrase.out" 2>&1 \
	&& grep -qx ok "$fx/passphrase.out" \
	&& [ "$(ssh-keygen -y -P 'new pw' -f "$fx/ttysealed" 2>/dev/null)" = "$(cat "$fx/ttysealed.pub")" ]; then
	echo "ok: sealed -- at a terminal the client asks a sealed key's passphrase, again after a wrong one, echoing neither; ssh-keygen -y and -p ask theirs"
else
	fail "sealed: at a terminal, $(cat "$fx/passphrase.out")"
fi

# host key types: a Dropbear with an RSA host key alone, then one with an
# ECDSA P-256 key alone; x-ssh's client checks each signature and records
# each key under its type, as Dropbear's own key files spell them
for t in rsa:ssh-rsa ecdsa:ecdsa-sha2-nistp256; do
	kind=${t%%:*}; type=${t##*:}
	tport=$((port + 40))
	"$db/dropbearkey" -t $kind -f "$fx/host-$kind" > /dev/null 2>&1
	mkdir -p "$fx/types-$kind"
	"$db/dropbear" -D "$fx" -p "127.0.0.1:$tport" -r "$fx/host-$kind" -F -s > "$fx/dropbear-$kind.log" 2>&1 &
	tpid=$!
	sleep 1
	out=$(HOME="$fx/types-$kind" "$X" -l ssh -- ssh -F none -o StrictHostKeyChecking=accept-new -p "$tport" -i "$fx/userkey" -l "$user" \
		127.0.0.1 "echo by $kind" < /dev/null 2> "$fx/client.err")
	status=$?
	kill $tpid 2>/dev/null; wait $tpid 2>/dev/null
	want=$("$db/dropbearkey" -y -f "$fx/host-$kind" 2>/dev/null | grep "^$type " | cut -d' ' -f1-2)
	line=$(cut -d' ' -f2-3 "$fx/types-$kind/.ssh/known_hosts" 2>/dev/null)
	if [ "$out" = "by $kind" ] && [ "$status" = 0 ] && [ -n "$want" ] && [ "$line" = "$want" ]; then
		echo "ok: host keys -- a $type host key checked and recorded"
	else
		fail "host keys: $type, output '$out' status $status, known_hosts '$line', the key '$want'"
	fi
done

# key types: x-ssh's ssh-keygen -l -v on RSA and ECDSA public keys, as
# OpenSSH's says them, randomart and all
ssh-keygen -q -t rsa -b 3072 -N '' -C rsa-key -f "$fx/rsa-key"
ssh-keygen -q -t ecdsa -b 384 -N '' -C ecdsa-key -f "$fx/ecdsa-key"
ours=$("$X" -l ssh -- ssh-keygen -l -v -f "$fx/rsa-key.pub" 2> "$fx/client.err"; "$X" -l ssh -- ssh-keygen -l -v -f "$fx/ecdsa-key.pub" 2>> "$fx/client.err")
theirs=$(ssh-keygen -l -v -f "$fx/rsa-key.pub"; ssh-keygen -l -v -f "$fx/ecdsa-key.pub")
if [ -n "$ours" ] && [ "$ours" = "$theirs" ]; then
	echo "ok: key types -- ssh-keygen -l -v on RSA and ECDSA keys as OpenSSH's"
else
	fail "key types: x-ssh '$ours', OpenSSH '$theirs'"
fi

# identities: keys x-ssh's ssh-keygen makes -- ECDSA on P-256, P-384 and
# P-521, RSA of 3072 bits, the default -- read by OpenSSH's with the
# fingerprint and randomart x-ssh printed and the public line it wrote
for t in ecdsa:256:ECDSA ecdsa:384:ECDSA ecdsa:521:ECDSA rsa:3072:RSA; do
	kind=${t%%:*}; rest=${t#*:}; b=${rest%%:*}; label=${rest#*:}
	"$X" -l ssh -- ssh-keygen -t $kind -b $b -N '' -C made-$kind -f "$fx/x$kind$b" > "$fx/xmade.out" 2> "$fx/client.err"
	status=$?
	ours=$(sed -n '/^The key fingerprint is:$/,$p' "$fx/xmade.out" | grep -v '^The key')
	theirs=$(ssh-keygen -l -v -f "$fx/x$kind$b" 2>> "$fx/client.err" | sed "s/^$b \(SHA256:[^ ]* made-$kind\) ($label)$/\1/")
	pub=$(cat "$fx/x$kind$b.pub" 2>/dev/null)
	theirpub=$(ssh-keygen -y -f "$fx/x$kind$b" 2>/dev/null)
	if [ "$status" = 0 ] && [ -n "$ours" ] && [ "$ours" = "$theirs" ] && [ "$pub" = "$theirpub" ]; then
		echo "ok: identities -- OpenSSH's ssh-keygen reads the $label $b key x-ssh made"
	else
		fail "identities: $label $b status $status, x-ssh '$ours', ssh-keygen '$theirs', .pub '$pub' vs '$theirpub'"
	fi
done
# x-ssh's -y and -l -v of OpenSSH's RSA and ECDSA private keys, and -p
# sealing them: OpenSSH's -y opens each under the new passphrase alone
ours=$(for k in rsa-key ecdsa-key; do
	"$X" -l ssh -- ssh-keygen -y -f "$fx/$k" 2>&1; "$X" -l ssh -- ssh-keygen -l -v -f "$fx/$k" 2>&1
	cp "$fx/$k" "$fx/$k.sealed"
	"$X" -l ssh -- ssh-keygen -p -P '' -N 'now sealed' -f "$fx/$k.sealed" 2>&1 | sed "s|$fx/||"
	ssh-keygen -y -P 'now sealed' -f "$fx/$k.sealed" 2>&1
	"$X" -l ssh -- ssh-keygen -y -P 'now sealed' -f "$fx/$k.sealed" 2>&1
done < /dev/null)
theirs=$(for k in rsa-key ecdsa-key; do
	ssh-keygen -y -f "$fx/$k"; ssh-keygen -l -v -f "$fx/$k"
	printf "Key has comment '%s'\nYour identification has been saved with the new passphrase.\n" "$k"
	ssh-keygen -y -f "$fx/$k"; ssh-keygen -y -f "$fx/$k"
done)
if [ -n "$ours" ] && [ "$ours" = "$theirs" ]; then
	echo "ok: identities -- x-ssh's -y, -l -v and -p of OpenSSH's RSA and ECDSA keys as OpenSSH's"
else
	fail "identities: x-ssh said
$ours
OpenSSH said
$theirs"
fi
# each authenticates the client: RSA by the rsa-sha2 Dropbear's
# server-sig-algs names, ECDSA P-384 OpenSSH's, and the P-256, P-521 and
# RSA keys x-ssh made
cat "$fx/rsa-key.pub" "$fx/ecdsa-key.pub" "$fx/xecdsa256.pub" "$fx/xecdsa521.pub" "$fx/xrsa3072.pub" >> "$fx/authorized_keys"
for k in rsa-key ecdsa-key xecdsa256 xecdsa521 xrsa3072; do
	out=$(HOME="$home" "$X" -l ssh -- ssh -F none -p "$port" -i "$fx/$k" -l "$user" 127.0.0.1 "echo by $k" < /dev/null 2> "$fx/client.err")
	if [ "$out" = "by $k" ]; then
		echo "ok: identities -- the client authenticated with $k"
	else
		fail "identities: a client with $k said '$out'"
	fi
done

# rewrite: -p turns Dropbear's key file into OpenSSH's
cp "$fx/hostkey" "$fx/host.rewritten"
"$X" -l ssh -- ssh-keygen -p -P '' -N '' -f "$fx/host.rewritten" > "$fx/rewrite.out" 2> "$fx/client.err"
status=$?
ours=$(ssh-keygen -y -f "$fx/host.rewritten" 2>> "$fx/client.err" | cut -d' ' -f1-2)
theirs=$("$db/dropbearkey" -y -f "$fx/hostkey" 2>/dev/null | sed -n 2p | cut -d' ' -f1-2)
if [ "$status" = 0 ] && grep -q 'Your identification has been saved with the new passphrase.' "$fx/rewrite.out" \
	&& [ -n "$ours" ] && [ "$ours" = "$theirs" ]; then
	echo "ok: rewrite -- OpenSSH's ssh-keygen reads Dropbear's key x-ssh rewrote"
else
	fail "rewrite: status $status, ssh-keygen '$ours', dropbearkey '$theirs'"
fi

# known: -F and -R as OpenSSH's do them, each on its own copy
printf 'a.example ssh-ed25519 AAAA1\n[h]:2222,h2 ssh-ed25519 AAAA2\n# a comment\nb.example ssh-ed25519 AAAA3\n' > "$fx/kh.ours"
cp "$fx/kh.ours" "$fx/kh.theirs"
ours=$("$X" -l ssh -- ssh-keygen -F '[h]:2222' -f "$fx/kh.ours" 2> "$fx/client.err"; echo "status $?"
	"$X" -l ssh -- ssh-keygen -R h2 -f "$fx/kh.ours" 2>> "$fx/client.err" | sed "s|$fx/kh.ours|KH|g"; cat "$fx/kh.ours")
theirs=$(ssh-keygen -F '[h]:2222' -f "$fx/kh.theirs"; echo "status $?"
	ssh-keygen -R h2 -f "$fx/kh.theirs" 2>/dev/null | sed "s|$fx/kh.theirs|KH|g"; cat "$fx/kh.theirs")
if [ "$ours" = "$theirs" ]; then
	echo "ok: known -- ssh-keygen -F and -R as OpenSSH's"
else
	fail "known: x-ssh said '$ours', OpenSSH '$theirs'"
fi

# config: a Host block's settings as OpenSSH's ssh -G prints them
printf 'Host gw\n  Hostname %%h.example.org\n  Port 2200\n  User git\n' > "$fx/config"
ours=$(HOME="$home" "$X" -l ssh -- ssh -F "$fx/config" -G gw 2> "$fx/client.err" | grep -E '^(hostname|port|user) ' | sort)
theirs=$(ssh -F "$fx/config" -G gw | grep -E '^(hostname|port|user) ' | sort)
if [ -n "$ours" ] && [ "$ours" = "$theirs" ]; then
	echo "ok: config -- ssh -G settles a Host block as OpenSSH's does"
else
	fail "config: x-ssh '$ours', OpenSSH '$theirs'"
fi

# strict violations: a server that offers a strict key exchange and
# breaks it with an IGNORE, before its KEXINIT and after, given up by
# this client as OpenSSH's gives it up -- the DISCONNECT sent, what it
# says, its port aside, and its status
peerx="$(cd "$(dirname "$0")" && pwd)/strict-peer.x"
svp=$((port + 60))
for when in before after; do
	for who in x o; do
		STRICT_ROLE=server STRICT_PORT=$svp STRICT_WHEN=$when "$X" -q -l ssh -f "$peerx" > "$fx/sv$who.peer" 2>> "$fx/client.err" &
		svpid=$!
		i=0
		while ! grep -q listening "$fx/sv$who.peer" 2>/dev/null && [ $i -lt 300 ]; do i=$((i + 1)); sleep 1; done
		if [ $who = x ]; then cl="$X -l ssh -- ssh"; else cl=ssh; fi
		# shellcheck disable=SC2086
		HOME="$home" $cl -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
			-p "$svp" 127.0.0.1 true < /dev/null > "$fx/sv$who.out" 2>&1
		echo "status $?" >> "$fx/sv$who.out"
		wait $svpid; svpid=
		svp=$((svp + 1))
	done
	xs=$(tr -d '\r' < "$fx/svx.out" | grep -v '^x: no current state image' | sed 's/ port [0-9]*:/ port P:/')
	os=$(tr -d '\r' < "$fx/svo.out" | sed 's/ port [0-9]*:/ port P:/')
	if [ "$xs" = "$os" ] && [ "$(cat "$fx/svx.peer")" = "$(cat "$fx/svo.peer")" ] && grep -q 'strict KEX violation' "$fx/svx.peer"; then
		echo "ok: strict violations -- an IGNORE $when KEXINIT: $(printf '%s' "$xs" | tr '\n' ' ')"
	else
		fail "strict violations: an IGNORE $when KEXINIT: x-ssh '$xs' and sent '$(cat "$fx/svx.peer")', OpenSSH '$os' and '$(cat "$fx/svo.peer")'"
	fi
done

# empty: a keyword with nothing after it refused, in a Host block that
# does not hold too, its name lowercased and the status as OpenSSH's
printf 'Host nomatch\n  User\nHost *\n  Port=\n  FrobNicate\n' > "$fx/empty_config"
norm() { tr -d '\r' | sed -e 's|^.*line \([0-9]*\): |line \1: |' -e 's|^.*: terminating|terminating|'; }
HOME="$home" "$X" -l ssh -- ssh -F "$fx/empty_config" -G gw > "$fx/empty.ours" 2>&1; s=$?
ours="$(norm < "$fx/empty.ours") status $s"
ssh -F "$fx/empty_config" -G gw > "$fx/empty.theirs" 2>&1; s=$?
theirs="$(norm < "$fx/empty.theirs") status $s"
if [ -n "$ours" ] && [ "$ours" = "$theirs" ]; then
	echo "ok: empty -- a keyword with no argument is refused as OpenSSH's ssh refuses it"
else
	fail "empty: x-ssh said '$ours', OpenSSH '$theirs'"
fi

# forward: -N -L, a local port carried through the Dropbear to its own
# ssh port: each connection reads the server's version line, two in turn
fport=$((port + 10))
xssh -N -L "$fport:127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/fwd.err" &
fwdpid=$!
i=0
while ! nc -z 127.0.0.1 "$fport" 2>/dev/null && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
one=$(nc -w 3 127.0.0.1 "$fport" < /dev/null 2>/dev/null | head -c 16)
two=$(nc -w 3 127.0.0.1 "$fport" < /dev/null 2>/dev/null | head -c 16)
kill_tree $fwdpid
fwdpid=
if [ "$one" = "SSH-2.0-dropbear" ] && [ "$two" = "SSH-2.0-dropbear" ]; then
	echo "ok: forward -- -L carries two connections in turn through the Dropbear"
else
	fail "forward: read '$one' then '$two' through the forwarded port"
	cat "$fx/fwd.err" >&2
fi

# remote: -N -R, the Dropbear listening for a port whose connections come
# here and go to its own ssh port, two in turn reading its version line
rport=$((port + 20))
xssh -N -R "$rport:127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/fwd.err" &
fwdpid=$!
i=0
while ! nc -z 127.0.0.1 "$rport" 2>/dev/null && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
one=$(nc -w 3 127.0.0.1 "$rport" < /dev/null 2>/dev/null | head -c 16)
two=$(nc -w 3 127.0.0.1 "$rport" < /dev/null 2>/dev/null | head -c 16)
kill_tree $fwdpid
fwdpid=
if [ "$one" = "SSH-2.0-dropbear" ] && [ "$two" = "SSH-2.0-dropbear" ]; then
	echo "ok: remote -- -R's connections come from the Dropbear and reach the host here, two in turn"
else
	fail "remote: read '$one' then '$two' through the remote port"
	cat "$fx/fwd.err" >&2
fi

# dynamic: -N -D, a SOCKS proxy here: nc asks it by SOCKS 5 and by SOCKS
# 4 for the Dropbear's ssh port, and each reads its version line
dport=$((port + 30))
xssh -N -D "$dport" 127.0.0.1 < /dev/null 2> "$fx/fwd.err" &
fwdpid=$!
i=0
while ! nc -z 127.0.0.1 "$dport" 2>/dev/null && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
five=$(nc -w 3 -X 5 -x "127.0.0.1:$dport" 127.0.0.1 "$port" < /dev/null 2>/dev/null | head -c 16)
four=$(nc -w 3 -X 4 -x "127.0.0.1:$dport" 127.0.0.1 "$port" < /dev/null 2>/dev/null | head -c 16)
kill_tree $fwdpid
fwdpid=
if [ "$five" = "SSH-2.0-dropbear" ] && [ "$four" = "SSH-2.0-dropbear" ]; then
	echo "ok: dynamic -- -D serves SOCKS 5 and SOCKS 4, each connection carried through the Dropbear"
else
	fail "dynamic: read '$five' by SOCKS 5, '$four' by SOCKS 4"
	cat "$fx/fwd.err" >&2
fi

# rdynamic: -N -R given only a port, the Dropbear listening for SOCKS
# that this client serves: nc asks through it by SOCKS 5 and SOCKS 4 for
# the Dropbear's ssh port as 127.0.0.1, which PermitRemoteOpen allows, and
# as localhost, which it does not and which reads nothing
rdport=$((port + 50))
xssh -N -R "$rdport" -o "PermitRemoteOpen=127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/fwd.err" &
fwdpid=$!
i=0
while ! nc -z 127.0.0.1 "$rdport" 2>/dev/null && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
five=$(nc -w 3 -X 5 -x "127.0.0.1:$rdport" 127.0.0.1 "$port" < /dev/null 2>/dev/null | head -c 16)
four=$(nc -w 3 -X 4 -x "127.0.0.1:$rdport" 127.0.0.1 "$port" < /dev/null 2>/dev/null | head -c 16)
denied=$(nc -w 3 -X 5 -x "127.0.0.1:$rdport" localhost "$port" < /dev/null 2>/dev/null | head -c 16)
kill_tree $fwdpid
fwdpid=
if [ "$five" = "SSH-2.0-dropbear" ] && [ "$four" = "SSH-2.0-dropbear" ] && [ -z "$denied" ]; then
	echo "ok: rdynamic -- -R port serves SOCKS 5 and SOCKS 4 at the Dropbear's end, PermitRemoteOpen holding"
else
	fail "rdynamic: read '$five' by SOCKS 5, '$four' by SOCKS 4, '$denied' where denied"
	cat "$fx/fwd.err" >&2
fi

# proxies: ProxyCommand through nc, then -J through two hops of the same
# Dropbear, each hop this client as `ssh` on the path, its settings from
# -F's file as OpenSSH passes them on
out=$(xssh -o "ProxyCommand nc 127.0.0.1 %p" 127.0.0.1 'echo through nc' < /dev/null 2> "$fx/client.err")
if [ "$out" = "through nc" ]; then
	echo "ok: proxycommand -- the connection carried by nc's standard input and output"
else
	fail "proxycommand: output '$out'"
fi
mkdir -p "$fx/jumpbin"
printf '#!/bin/sh\nHOME="%s" exec "%s" -l ssh -- ssh "$@"\n' "$home" "$X" > "$fx/jumpbin/ssh"
chmod +x "$fx/jumpbin/ssh"
printf 'Host *\n  Port %s\n  User %s\n  IdentityFile %s\n  StrictHostKeyChecking accept-new\n' "$port" "$user" "$fx/userkey" > "$fx/jump.config"
out=$(PATH="$fx/jumpbin:$PATH" HOME="$home" "$X" -l ssh -- ssh -F "$fx/jump.config" -J 127.0.0.1,localhost 127.0.0.1 'echo through two hops' < /dev/null 2> "$fx/client.err")
if [ "$out" = "through two hops" ]; then
	echo "ok: proxyjump -- -J through two hops, each this client with -W"
else
	fail "proxyjump: output '$out'"
fi

# flags: -b binds the loopback and connects from it; -E puts a refused
# connection's message in the file, as OpenSSH's log writes it; -f
# returns once authenticated and the command finishes in the background;
# KnownHostsCommand vouches for a host no file knows, told the reason
# and the name looked up
out=$(xssh -b 127.0.0.1 127.0.0.1 'echo bound' < /dev/null 2> "$fx/client.err")
if [ "$out" = "bound" ]; then
	echo "ok: bind -- -b connects from the address named"
else
	fail "bind: output '$out'"
fi
xssh -E "$fx/client.log" -p 1 127.0.0.1 true < /dev/null 2> "$fx/client.err"
if [ "$(cat "$fx/client.log")" = "$(printf 'ssh: connect to host 127.0.0.1 port 1: Connection refused\r')" ] && [ ! -s "$fx/client.err" ]; then
	echo "ok: logfile -- -E appends the log to its file, not standard error"
else
	fail "logfile: '$(cat "$fx/client.log" 2>/dev/null)'"
fi
rm -f "$fx/forked"
xssh -f 127.0.0.1 "sleep 2; echo forked > '$fx/forked'" < /dev/null 2> "$fx/client.err"
status=$?
early=$([ -f "$fx/forked" ] && echo yes || echo no)
sleep 5
if [ $status -eq 0 ] && [ "$early" = no ] && [ "$(cat "$fx/forked" 2>/dev/null)" = forked ]; then
	echo "ok: fork -- -f returns once authenticated, the command finishing behind it"
else
	fail "fork: status $status, early $early"
fi
printf '#!/bin/sh\necho "$1 $2" > "%s/khc.args"\ncat "%s/khc.lines"\n' "$fx" "$fx" > "$fx/khc"
chmod +x "$fx/khc"
grep -h . "$home/.ssh/known_hosts" > "$fx/khc.lines"
out=$(xssh -o StrictHostKeyChecking=yes -o "UserKnownHostsFile $fx/none" -o "KnownHostsCommand $fx/khc %I %H" \
	127.0.0.1 'echo known by command' < /dev/null 2> "$fx/client.err")
if [ "$out" = "known by command" ] && [ "$(cat "$fx/khc.args")" = "HOSTNAME [127.0.0.1]:$port" ]; then
	echo "ok: knownhostscommand -- the command's lines vouch for the host, told HOSTNAME and the name"
else
	fail "knownhostscommand: output '$out', args '$(cat "$fx/khc.args" 2>/dev/null)'"
fi

# stdio: -W, the client's own output carried from the Dropbear's own ssh
# port through it: its version line
out=$(xssh -W "127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/fwd.err" | head -c 16)
if [ "$out" = "SSH-2.0-dropbear" ]; then
	echo "ok: stdio -- -W carries the Dropbear's own version line to standard output"
else
	fail "stdio: read '$out'"
	cat "$fx/fwd.err" >&2
fi

# idle: -N with ChannelTimeout global=2 and nothing to carry ends on the
# client's own clock
start=$(date +%s)
xssh -N -o ChannelTimeout=global=2 127.0.0.1 < /dev/null > /dev/null 2> "$fx/fwd.err"
status=$?
took=$(( $(date +%s) - start ))
if [ "$status" = 255 ] && [ $took -lt 40 ] && grep -q 'ChannelTimeout' "$fx/fwd.err"; then
	echo "ok: idle -- ChannelTimeout ends the connection on the client's clock (${took}s)"
else
	fail "idle: status $status after ${took}s"
	cat "$fx/fwd.err" >&2
fi

# krl: x-ssh's ssh-keygen -k writes the KRL OpenSSH's writes of the same
# keys and specification, the time it was made aside; -u adds to one as
# OpenSSH's does; -Q and -Q -l say what OpenSSH's do of each key; each
# refusal in OpenSSH's words
k="$fx/krl"
mkdir -p "$k"
ssh-keygen -q -t ed25519 -N '' -C kca -f "$k/ca"
ssh-keygen -q -t ed25519 -N '' -C one -f "$k/one"
ssh-keygen -q -t ecdsa -N '' -C two -f "$k/two"
ssh-keygen -q -t rsa -b 2048 -N '' -C three -f "$k/three"
ssh-keygen -q -t ed25519 -N '' -C four -f "$k/four"
ssh-keygen -q -t ed25519 -N '' -C five -f "$k/five"
ssh-keygen -q -s "$k/ca" -I serial7 -z 7 "$k/one.pub" 2> /dev/null
ssh-keygen -q -s "$k/ca" -I byid "$k/two.pub" 2> /dev/null
ssh-keygen -q -s "$k/ca" -I alice -z 300 "$k/four.pub" 2> /dev/null
{
	echo '# serials listed, in a range and in a bitmap'
	for s in 1 3 5 100-200 1000 1002 1003 1005-1010 5000-5003 0x2000 017 40000; do echo "serial: $s"; done
	echo '  id: alice'
	printf 'id: carol\t# a comment\n'
	echo "key: $(cut -d' ' -f1-2 "$k/four.pub")"
	echo "sha1: $(cut -d' ' -f1-2 "$k/two.pub")"
	echo "SHA256: $(cut -d' ' -f1-2 "$k/five.pub")"
	echo "hash: $(ssh-keygen -lf "$k/three.pub" | cut -d' ' -f2)"
} > "$k/spec"
printf 'id: bob\nid: alice\nserial: 7\n' > "$k/wild"
undated() { head -c 20 "$1"; tail -c +29 "$1"; }
for who in x o; do
	if [ $who = x ]; then kg="$X -l ssh -- ssh-keygen"; else kg=ssh-keygen; fi
	{
		$kg -k -f "$k/$who.krl" -s "$k/ca.pub" -z 9 -C 'a comment' "$k/spec" "$k/one-cert.pub" "$k/two-cert.pub" "$k/five.pub" 2>&1; echo "status $?"
		$kg -k -f "$k/$who.wild" -s none "$k/wild" 2>&1; echo "status $?"
	} > "$k/$who.said"
done
xu="$k/x.krl.u"; ou="$k/o.krl.u"
cp "$k/o.krl" "$xu"; cp "$k/o.krl" "$ou"
"$X" -l ssh -- ssh-keygen -q -k -u -f "$xu" -s "$k/ca.pub" "$k/wild" "$k/four-cert.pub" 2>> "$fx/client.err"
ssh-keygen -q -k -u -f "$ou" -s "$k/ca.pub" "$k/wild" "$k/four-cert.pub"
if cmp -s "$k/x.said" "$k/o.said" && [ "$(undated "$k/x.krl" | od -c)" = "$(undated "$k/o.krl" | od -c)" ] \
	&& [ "$(undated "$k/x.wild" | od -c)" = "$(undated "$k/o.wild" | od -c)" ] && cmp -s "$xu" "$ou"; then
	echo "ok: krl -- ssh-keygen -k and -k -u write OpenSSH's KRLs byte for byte ($(wc -c < "$k/o.krl" | tr -d ' ') bytes)"
else
	{ echo "x-ssh:"; cat "$k/x.said"; echo "OpenSSH:"; cat "$k/o.said"; } > "$fx/client.err"
	fail "krl: ssh-keygen -k wrote another KRL"
fi
keys="$k/one.pub $k/one-cert.pub $k/two-cert.pub $k/three.pub $k/four.pub $k/four-cert.pub $k/five.pub $k/ca.pub"
for who in x o; do
	if [ $who = x ]; then kg="$X -l ssh -- ssh-keygen"; else kg=ssh-keygen; fi
	{
		# shellcheck disable=SC2086
		$kg -Q -f "$k/o.krl" $keys 2>&1; echo "status $?"
		$kg -Q -l -f "$k/o.krl.u" "$k/five.pub" 2>&1; echo "status $?"
		$kg -Q -l -f "$k/o.wild" "$k/four.pub" 2>&1; echo "status $?"
	} > "$k/$who.q"
done
if cmp -s "$k/x.q" "$k/o.q"; then
	echo "ok: krl -- ssh-keygen -Q and -Q -l say what OpenSSH's do ($(grep -c REVOKED "$k/o.q") keys revoked)"
else
	{ echo "x-ssh:"; cat "$k/x.q"; echo "OpenSSH:"; cat "$k/o.q"; } > "$fx/client.err"
	fail "krl: ssh-keygen -Q"
fi
printf 'serial: 12x\n' > "$k/bad-serial"
printf 'serial: 9-3\n' > "$k/bad-range"
printf 'hash: MD5:00\n' > "$k/bad-hash"
printf 'not a key\n' > "$k/bad-key"
printf 'SSHKRL\n\000\000\000\000\001' > "$k/short.krl"
# NAME|ssh-keygen's arguments
krlerrs="no file|-k $k/spec
a serial with no CA|-k -f $k/e.krl $k/wild
a serial not a number|-k -f $k/e.krl -s $k/ca.pub $k/bad-serial
a range backwards|-k -f $k/e.krl -s $k/ca.pub $k/bad-range
a hash not SHA256|-k -f $k/e.krl $k/bad-hash
a line not a key|-k -f $k/e.krl $k/bad-key
a file missing|-k -f $k/e.krl $k/missing
a CA missing|-k -f $k/e.krl -s $k/missing $k/wild
a KRL to add to missing|-k -u -f $k/missing.krl $k/wild
no KRL to check|-Q $k/one.pub
a KRL missing|-Q -f $k/missing.krl $k/one.pub
a KRL not one|-Q -f $k/spec $k/one.pub
a KRL cut short|-Q -f $k/short.krl $k/one.pub"
while IFS='|' read -r name args; do
	# shellcheck disable=SC2086
	xo=$("$X" -l ssh -- ssh-keygen $args 2>&1; echo "status $?")
	# shellcheck disable=SC2086
	oo=$(ssh-keygen $args 2>&1; echo "status $?")
	if [ "$xo" = "$oo" ]; then
		echo "ok: krl -- $name: $(printf '%s' "$xo" | head -1 | tr -d '\r' | sed "s|$k/||g"), $(printf '%s' "$xo" | tail -1)"
	else
		printf 'x-ssh:\n%s\nOpenSSH:\n%s\n' "$xo" "$oo" > "$fx/client.err"
		fail "krl: $name"
	fi
done <<CASES
$krlerrs
CASES
# -Q checks each key a file lists, as OpenSSH has since 2026-10-30
# (upstream da04dd48ee), after the 10.5p1 here, which checks the first;
# a key with no comment is named by its file
{ cat "$k/one.pub"; cut -d' ' -f1-2 "$k/five.pub"; } > "$k/both.pub"
out=$("$X" -l ssh -- ssh-keygen -Q -f "$k/o.krl" "$k/both.pub" 2>&1; echo "status $?")
if [ "$out" = "$(printf '%s (one): ok\n%s (%s): REVOKED\nstatus 1' "$k/both.pub" "$k/both.pub" "$k/both.pub")" ]; then
	echo "ok: krl -- -Q checks each key of a file, as OpenSSH since 2026-10-30"
else
	fail "krl: -Q of a file of two keys said '$out'"
fi

# a # in a specification line starts a comment only at the start of the
# line or after a blank, as OpenSSH has since 2026-11-26 (upstream
# f154eff2a9), after the 10.5p1 here, which ends the line at any #
printf 'id: has#hash # a comment\n' > "$k/hashid"
"$X" -l ssh -- ssh-keygen -q -k -f "$k/hashid.krl" -s none "$k/hashid" 2>> "$fx/client.err"
if ssh-keygen -Q -l -f "$k/hashid.krl" 2>&1 | grep -qx 'id: has#hash'; then
	echo "ok: krl -- a # within a key id is kept, as OpenSSH since 2026-11-26"
else
	fail "krl: the key id with a # in it was not kept"
fi

# keys revoked whole are written shortest first, then by their bytes, as
# OpenSSH has since 2026-11-10 (upstream d008181115), after the 10.5p1
# here, which orders them by their bytes first
"$X" -l ssh -- ssh-keygen -q -k -f "$k/order.krl" "$k/three.pub" "$k/five.pub" 2>> "$fx/client.err"
order=$(grep -abo 'ssh-ed25519\|ssh-rsa' "$k/order.krl" | cut -d: -f2 | tr '\n' ' ')
ssh-keygen -Q -f "$k/order.krl" "$k/three.pub" "$k/five.pub" > "$k/order.q" 2>&1
if [ "$order" = "ssh-ed25519 ssh-rsa " ] && [ "$(grep -c REVOKED "$k/order.q")" = 2 ]; then
	echo "ok: krl -- keys revoked whole are written shortest first, as OpenSSH since 2026-11-10"
else
	fail "krl: keys revoked whole written in the order '$order'"
fi

# git: x-ssh's ssh as git's, a wrapper named ssh so git gives it OpenSSH's
# options -- the port by -p, and -o SendEnv=GIT_PROTOCOL
src="$fx/src.git"
git init -q --bare "$src"
git init -q "$fx/work"
( cd "$fx/work" && printf 'one\n' > a && mkdir -p d && printf 'two\n' > d/b \
	&& git add a d && git -c user.name=o -c user.email=o@o commit -q -m first \
	&& printf 'three\n' >> a && git -c user.name=o -c user.email=o@o commit -q -am second \
	&& git push -q "$src" HEAD:refs/heads/main )
mkdir -p "$fx/gitbin"
printf '#!/bin/sh\nHOME="%s" exec "%s" -l ssh -- ssh -F none -i "%s" -l %s "$@"\n' "$home" "$X" "$fx/userkey" "$user" > "$fx/gitbin/ssh"
chmod +x "$fx/gitbin/ssh"
GIT_SSH="$fx/gitbin/ssh" git clone -q -b main "ssh://127.0.0.1:$port$src" "$fx/dst" 2> "$fx/client.err"
want=$(git -C "$src" rev-parse main)
got=$(git -C "$fx/dst" rev-parse HEAD 2>/dev/null)
if [ "$got" = "$want" ] && git -C "$fx/dst" fsck --no-progress > /dev/null 2>> "$fx/client.err"; then
	echo "ok: git -- a clone through x-ssh has $want and checks clean"
else
	fail "git: the clone's HEAD '$got', the repository's '$want'"
fi

exit $failed
