#!/bin/sh
# tests/oracle/sshd.sh -- x-ssh's client against OpenSSH's server.
#
# Usage: X=/path/to/x sh tests/oracle/sshd.sh [SSHD] [PORT]
#
# SSHD is OpenSSH's server (/usr/sbin/sshd by default), run unprivileged
# on 127.0.0.1:PORT with a configuration of its own: a fresh ssh-ed25519
# host key and user key, the user's public half its authorized_keys.
# Through it, each checked against what OpenSSH says or reads:
#
#   strict   a strict key exchange agreed (OpenSSH's PROTOCOL 1.9), the
#            trace saying so, and a command run under the keys after
#   rekey    another key exchange: this client starting them under
#            RekeyLimit, by its bytes, under -C, and by its interval when
#            idle; a second server under RekeyLimit starting them; the
#            bytes whole
#   forward  -N -L, a local port carried to the server's own ssh port,
#            read once the server has sent its EXT_INFO and host keys
#            and nothing more
#   sockets  Unix-socket forwards, OpenSSH's streamlocal, each way:
#            -L from a socket here to the server's port, made mode
#            srw------- under StreamLocalBindMask's default; -L from a
#            port here to a socket there; -R from a socket there to the
#            server's port; -R from a port there to a socket here; and
#            -L socket to socket under StreamLocalBindMask 0077, made
#            srwx------
#   taken    a file in a local socket's place: OpenSSH's client's words,
#            the command run all the same; under StreamLocalBindUnlink
#            yes the file removed and the socket made
#   refused  the server refusing a remote socket in a file's place:
#            OpenSSH's client's warning
#   host certificates  a second sshd with a HostCertificate, each case
#            run by x-ssh's client and OpenSSH's under StrictHostKeyChecking
#            yes, their output and status the same: an @cert-authority
#            line and a principal naming the host, a principal pattern, a
#            principal elsewhere, an expired certificate, the plain key
#            known, another CA named
#   user certificates  a third sshd trusting a user CA, with no authorized
#            keys: an Ed25519 and an RSA certificate beside their keys, one
#            for another principal, one by CertificateFile, a key without
#            its certificate, each the same from x-ssh's client as from
#            OpenSSH's; a sealed key's certificate under expect
#   compression  -C: 120000-odd bytes of text and random bytes through
#            cat both ways under zlib@openssh.com, the trace saying so;
#            Compression no leaving it off
#
# A socket stand-in, nc -lU, serves one connection: each is started
# after its listener is found, so the probe does not take it.
set -u
sshd=${1:-/usr/sbin/sshd}
port=${2:-22740}
X=${X:-x}
# a sockaddr_un path holds 104 bytes: the fixture's paths stay short
fx=$(mktemp -d "${TMPDIR:-/tmp}/x-ssh-sshd.XXXXXX")
kill_tree() {
	[ -n "${1:-}" ] || return 0
	for c in $(ps -axo pid,ppid | awk -v p="$1" '$2 == p { print $1 }'); do kill_tree "$c"; done
	kill "$1" 2>/dev/null
}
dpid=
cpid=
spid=
trap 'kill $dpid ${cpid2:-} ${upid:-} ${rkpid:-} 2>/dev/null; kill_tree $cpid; kill_tree $spid; rm -rf "$fx"' EXIT
ssh-keygen -q -t ed25519 -N '' -f "$fx/hostkey"
ssh-keygen -q -t ed25519 -N '' -C x-ssh-sshd -f "$fx/userkey"
cp "$fx/userkey.pub" "$fx/authorized_keys"
printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/hostkey\nAuthorizedKeysFile %s/authorized_keys\nPidFile %s/sshd.pid\nUsePAM no\nStrictModes no\n' \
	"$port" "$fx" "$fx" "$fx" > "$fx/sshd_config"
"$sshd" -D -e -f "$fx/sshd_config" > "$fx/sshd.log" 2>&1 &
dpid=$!
sleep 1
user=$(id -un)
home="$fx/home"
mkdir -p "$home"
opts="-F none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p $port -i $fx/userkey -l $user"
xssh() { HOME="$home" "$X" -l ssh -- ssh $opts "$@"; }
ossh() { ssh $opts -o LogLevel=INFO "$@"; }
# what a client said, without the host key added to /dev/null, the
# launcher's note of a state image written for the fixture's home, or
# OpenSSH's \r: x-ssh ends a line on standard error with \n alone
said() { grep -v -e "^Warning: Permanently added" -e "^x: no current state image" | tr -d "\r"; }
failed=0

fail() {
	echo "FAIL: $1" >&2
	cat "$fx/client.err" >&2
	tail -5 "$fx/sshd.log" >&2
	failed=1
}

waitsock() { i=0; while ! [ -S "$1" ] && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done; }
waitport() { i=0; while ! nc -z 127.0.0.1 "$1" 2>/dev/null && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done; }
# a socket that says hello-unix to the one connection it takes
standin() { rm -f "$1"; ( (printf 'hello-unix\n'; sleep 15) | nc -lU "$1" > /dev/null) & spid=$!; sleep 1; }
# up to 16 bytes from a port or (-U) a socket, the writing side left open
readport() { (sleep 6) | nc -w 4 127.0.0.1 "$1" 2>/dev/null | head -c 16; }
readsock() { (sleep 6) | nc -w 4 -U "$1" 2>/dev/null | head -c 16; }
mode() { ls -l "$1" 2>/dev/null | cut -c1-10; }
done_with() { kill_tree $cpid; cpid=; kill_tree $spid; spid=; }

# strict: a strict key exchange agreed with OpenSSH's server (OpenSSH's
# PROTOCOL 1.9), the trace saying so, and a command run under the keys
# after, as it runs only if both ends put the sequence numbers back to 0
got=$(xssh -v 127.0.0.1 'echo strict' < /dev/null 2> "$fx/client.err")
if [ "$got" = strict ] && grep -q "strict key exchange" "$fx/client.err"; then
	echo "ok: strict -- a strict key exchange agreed with OpenSSH's server, a command run after it"
else
	fail "strict: '$got'"
fi

# rekey: another key exchange with OpenSSH's server, this client starting
# them under RekeyLimit 64K, with -C and without, and by its interval
# over an idle session; then a second server under RekeyLimit 64K
# starting them; what went through `cat` whole, and the trace counting
# them
awk 'BEGIN { for (i = 0; i < 20000; i++) printf "line %d of the rekeyed text\n", i }' > "$fx/rk.in"
head -c 100000 /dev/urandom >> "$fx/rk.in"
rkwant=$(cksum < "$fx/rk.in")
got=$(xssh -v -o RekeyLimit=64K 127.0.0.1 cat < "$fx/rk.in" 2> "$fx/client.err" | cksum)
gotc=$(xssh -v -C -o RekeyLimit=64K 127.0.0.1 cat < "$fx/rk.in" 2> "$fx/rekeyc.err" | cksum)
nc=$(grep -c "another key exchange" "$fx/rekeyc.err")
n=$(grep -c "another key exchange" "$fx/client.err")
idle=$(xssh -v -o "RekeyLimit=default 2" 127.0.0.1 'sleep 5; echo idle' < /dev/null 2> "$fx/rekeyi.err")
ni=$(grep -c "another key exchange" "$fx/rekeyi.err")
if [ "$got" = "$rkwant" ] && [ "$n" -gt 1 ] && [ "$gotc" = "$rkwant" ] && [ "$nc" -gt 1 ] && [ "$idle" = idle ] && [ "$ni" -gt 0 ]; then
	echo "ok: rekey -- this client starts another key exchange, $n by RekeyLimit's bytes, $nc under -C, $ni by its interval over an idle session"
else
	cat "$fx/rekeyc.err" "$fx/rekeyi.err" >> "$fx/client.err"
	fail "rekey: this client's RekeyLimit: '$got', '$gotc' under -C, wanted '$rkwant', $n and $nc exchanges; idle said '$idle', $ni exchanges"
fi
rkport=$((port + 20))
sed -e "s/^Port .*/Port $rkport/" -e "s|^PidFile .*|PidFile $fx/rk.pid|" "$fx/sshd_config" > "$fx/rk_config"
printf 'RekeyLimit 64K\nLogLevel DEBUG1\n' >> "$fx/rk_config"
"$sshd" -D -e -f "$fx/rk_config" > "$fx/rk.log" 2>&1 &
rkpid=$!
waitport "$rkport"
got=$(HOME="$home" "$X" -l ssh -- ssh $(printf '%s' "$opts" | sed "s/-p $port/-p $rkport/") -v 127.0.0.1 cat < "$fx/rk.in" 2> "$fx/client.err" | cksum)
n=$(grep -c "another key exchange" "$fx/client.err")
sent=$(grep -c "SSH2_MSG_KEXINIT sent" "$fx/rk.log")
kill $rkpid 2>/dev/null; rkpid=
if [ "$got" = "$rkwant" ] && [ "$n" -gt 1 ] && [ "$sent" -gt 2 ]; then
	echo "ok: rekey -- OpenSSH's server starts another key exchange, $n of them, the bytes through whole"
else
	tail -5 "$fx/rk.log" >> "$fx/client.err"
	fail "rekey: OpenSSH's server's RekeyLimit: '$got', wanted '$rkwant', $n exchanges, $sent KEXINITs sent"
fi

# forward: -N -L to the server's own port
xssh -N -L "$((port + 1)):127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/client.err" &
cpid=$!
waitport $((port + 1))
got=$(readport $((port + 1)))
done_with
if [ "$got" = "SSH-2.0-OpenSSH_" ]; then
	echo "ok: forward -- -N -L carried to the server's own port"
else
	fail "forward: read '$got'"
fi

# sockets: -L from a socket here
xssh -N -L "$fx/l.sock:127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/client.err" &
cpid=$!
waitsock "$fx/l.sock"
got=$(readsock "$fx/l.sock")
m=$(mode "$fx/l.sock")
done_with
if [ "$got" = "SSH-2.0-OpenSSH_" ] && [ "$m" = "srw-------" ]; then
	echo "ok: sockets -- -L from a socket here, made $m"
else
	fail "sockets: -L from a socket read '$got', mode '$m'"
fi

# sockets: -L to a socket there
xssh -N -L "$((port + 2)):$fx/there.sock" 127.0.0.1 < /dev/null 2> "$fx/client.err" &
cpid=$!
waitport $((port + 2))
standin "$fx/there.sock"
got=$(readport $((port + 2)))
done_with
if [ "$got" = "hello-unix" ]; then
	echo "ok: sockets -- -L to a socket there"
else
	fail "sockets: -L to a socket read '$got'"
fi

# sockets: -R from a socket there
xssh -N -R "$fx/r.sock:127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/client.err" &
cpid=$!
waitsock "$fx/r.sock"
got=$(readsock "$fx/r.sock")
done_with
if [ "$got" = "SSH-2.0-OpenSSH_" ]; then
	echo "ok: sockets -- -R from a socket there"
else
	fail "sockets: -R from a socket read '$got'"
fi

# sockets: -R to a socket here
xssh -N -R "$((port + 3)):$fx/here.sock" 127.0.0.1 < /dev/null 2> "$fx/client.err" &
cpid=$!
waitport $((port + 3))
standin "$fx/here.sock"
got=$(readport $((port + 3)))
done_with
if [ "$got" = "hello-unix" ]; then
	echo "ok: sockets -- -R to a socket here"
else
	fail "sockets: -R to a socket read '$got'"
fi

# sockets: socket to socket under a mask of 0077
xssh -o StreamLocalBindMask=0077 -N -L "$fx/m.sock:$fx/far.sock" 127.0.0.1 < /dev/null 2> "$fx/client.err" &
cpid=$!
waitsock "$fx/m.sock"
standin "$fx/far.sock"
got=$(readsock "$fx/m.sock")
m=$(mode "$fx/m.sock")
done_with
if [ "$got" = "hello-unix" ] && [ "$m" = "srwx------" ]; then
	echo "ok: sockets -- -L socket to socket, made $m under StreamLocalBindMask 0077"
else
	fail "sockets: socket to socket read '$got', mode '$m'"
fi

# taken: a file in the local socket's place
touch "$fx/taken.sock"
ours=$(xssh -L "$fx/taken.sock:127.0.0.1:$port" 127.0.0.1 'echo ran' < /dev/null 2>&1 | said)
theirs=$(ossh -L "$fx/taken.sock:127.0.0.1:$port" 127.0.0.1 'echo ran' < /dev/null 2>&1 | said)
if [ "$ours" = "$theirs" ] && [ -n "$ours" ]; then
	echo "ok: taken -- a file in the socket's place said as OpenSSH says it"
else
	echo "$ours" > "$fx/client.err"
	fail "taken: x-ssh said the above, OpenSSH '$theirs'"
fi
xssh -o StreamLocalBindUnlink=yes -N -L "$fx/taken.sock:127.0.0.1:$port" 127.0.0.1 < /dev/null 2> "$fx/client.err" &
cpid=$!
waitsock "$fx/taken.sock"
got=$(readsock "$fx/taken.sock")
done_with
if [ "$got" = "SSH-2.0-OpenSSH_" ]; then
	echo "ok: taken -- StreamLocalBindUnlink yes removes the file and listens"
else
	fail "taken: under StreamLocalBindUnlink read '$got'"
fi

# refused: the server refusing a remote socket
touch "$fx/rtaken.sock"
ours=$(xssh -R "$fx/rtaken.sock:127.0.0.1:$port" 127.0.0.1 'sleep 1; echo ran' < /dev/null 2>&1 | said)
theirs=$(ossh -R "$fx/rtaken.sock:127.0.0.1:$port" 127.0.0.1 'sleep 1; echo ran' < /dev/null 2>&1 | said)
if [ "$ours" = "$theirs" ] && [ -n "$ours" ]; then
	echo "ok: refused -- a remote socket refused said as OpenSSH says it"
else
	echo "$ours" > "$fx/client.err"
	fail "refused: x-ssh said the above, OpenSSH '$theirs'"
fi

# host certificates: OpenSSH's sshd serving a host certificate, each case
# run by x-ssh's client and by OpenSSH's, their output and status compared
ssh-keygen -q -t ed25519 -N '' -f "$fx/hca"
ssh-keygen -q -t ed25519 -N '' -C hcert -f "$fx/hcert"
cport=$((port + 10))
cpid2=
certd() {
	kill $cpid2 2>/dev/null; cpid2=
	rm -f "$fx/hcert-cert.pub"
	ssh-keygen -q -s "$fx/hca" -I "x-ssh test host" -h "$@" "$fx/hcert.pub"
	printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/hcert\nHostCertificate %s/hcert-cert.pub\nAuthorizedKeysFile %s/authorized_keys\nPidFile %s/sshd2.pid\nUsePAM no\nStrictModes no\n' \
		"$cport" "$fx" "$fx" "$fx" "$fx" > "$fx/sshd2_config"
	"$sshd" -D -e -f "$fx/sshd2_config" > "$fx/sshd2.log" 2>&1 &
	cpid2=$!
	waitport $cport
}
# each client with known_hosts holding $1 alone, StrictHostKeyChecking yes
both() {
	printf '%s\n' "$1" > "$fx/kh"
	copts="-F none -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$fx/kh -o GlobalKnownHostsFile=/dev/null -p $cport -i $fx/userkey -l $user"
	HOME="$home" "$X" -l ssh -- ssh $copts 127.0.0.1 echo in > "$fx/both.out" 2>&1 < /dev/null; xs=$?; xo=$(said < "$fx/both.out")
	ssh $copts 127.0.0.1 echo in > "$fx/both.out" 2>&1 < /dev/null; os=$?; oo=$(said < "$fx/both.out")
}
ca="@cert-authority * $(cut -d' ' -f1,2 "$fx/hca.pub")"
plain="[127.0.0.1]:$cport $(cut -d' ' -f1,2 "$fx/hcert.pub")"
for case in "good|-n 127.0.0.1|$ca" "pattern|-n 127.0.0.*|$ca" "principal|-n elsewhere|$ca" "expired|-n 127.0.0.1 -V 20200101:20200102|$ca" \
	"plain|-n 127.0.0.1|$plain" "other CA|-n 127.0.0.1|@cert-authority * $(cut -d' ' -f1,2 "$fx/userkey.pub")"; do
	label=${case%%|*}; rest=${case#*|}; signing=${rest%%|*}; line=${rest#*|}
	# shellcheck disable=SC2086
	certd $signing
	both "$line"
	if [ "$xo" = "$oo" ] && [ "$xs" = "$os" ]; then
		echo "ok: host certificates -- $label: $(printf '%s' "$xo" | tr '\n' ' ')"
	else
		printf 'x-ssh: %s\nOpenSSH: %s\n' "$xo" "$oo" > "$fx/client.err"
		fail "host certificates: $label"
	fi
done
kill $cpid2 2>/dev/null

# user certificates: an sshd that trusts a user CA and has no authorized
# keys, so a certificate alone lets a user in; each case run by x-ssh's
# client and by OpenSSH's, their output and status compared
ssh-keygen -q -t ed25519 -N '' -f "$fx/uca"
mkdir -p "$fx/uc"
for k in ed rsa bad cf sealed; do
	case $k in rsa) t="-t rsa -b 2048" ;; *) t="-t ed25519" ;; esac
	pass=''; [ $k = sealed ] && pass=sesame
	# shellcheck disable=SC2086
	ssh-keygen -q $t -N "$pass" -C "uc-$k" -f "$fx/uc/$k"
	principal=$user; [ $k = bad ] && principal=nobody
	ssh-keygen -q -s "$fx/uca" -I "uc-$k" -n "$principal" "$fx/uc/$k.pub"
done
mv "$fx/uc/cf-cert.pub" "$fx/uc/elsewhere.pub"
uport=$((port + 11))
printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/hostkey\nTrustedUserCAKeys %s/uca.pub\nAuthorizedKeysFile none\nPidFile %s/sshd3.pid\nUsePAM no\nStrictModes no\nPerSourcePenalties no\n' \
	"$uport" "$fx" "$fx" "$fx" > "$fx/sshd3_config"
"$sshd" -D -e -f "$fx/sshd3_config" > "$fx/sshd3.log" 2>&1 &
upid=$!
waitport $uport
uopts="-F none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentityAgent=none -o IdentitiesOnly=yes -o BatchMode=yes -o PreferredAuthentications=publickey -p $uport -l $user"
for case in "ed25519 beside its key|-i $fx/uc/ed" "RSA beside its key|-i $fx/uc/rsa" "a principal not the user's|-i $fx/uc/bad" \
	"CertificateFile|-i $fx/uc/cf -o CertificateFile=$fx/uc/elsewhere.pub" "the key alone|-i $fx/uc/cf"; do
	label=${case%%|*}; extra=${case#*|}
	# shellcheck disable=SC2086
	HOME="$home" "$X" -l ssh -- ssh $uopts $extra 127.0.0.1 echo in > "$fx/both.out" 2>&1 < /dev/null; xs=$?; xo=$(said < "$fx/both.out")
	# shellcheck disable=SC2086
	ssh $uopts $extra 127.0.0.1 echo in > "$fx/both.out" 2>&1 < /dev/null; os=$?; oo=$(said < "$fx/both.out")
	if [ "$xo" = "$oo" ] && [ "$xs" = "$os" ]; then
		echo "ok: user certificates -- $label: $(printf '%s' "$xo" | tr '\n' ' ')"
	else
		printf 'x-ssh (%s): %s\nOpenSSH (%s): %s\n' "$xs" "$xo" "$os" "$oo" > "$fx/client.err"
		tail -5 "$fx/sshd3.log" >> "$fx/client.err"
		fail "user certificates: $label"
	fi
done
# a sealed key's certificate: offered, the passphrase asked once the server takes it
if command -v expect > /dev/null; then
	# BatchMode=yes left out: the first value of an option is the one taken
	sopts=$(printf %s "$uopts" | sed "s/ -o BatchMode=yes//")
	for who in x-ssh openssh; do
		if [ $who = x-ssh ]; then cmd="env HOME=$home $X -l ssh -- ssh"; else cmd=ssh; fi
		expect -c "set timeout 60; spawn $cmd $sopts -i $fx/uc/sealed 127.0.0.1 echo in; expect \"passphrase\" { send \"sesame\\r\" }; expect eof" > "$fx/$who.exp" 2>&1
	done
	if grep -q '^in' "$fx/x-ssh.exp" && grep -q '^in' "$fx/openssh.exp"; then
		echo "ok: user certificates -- a sealed key's certificate, its passphrase asked once the server takes it"
	else
		cat "$fx/x-ssh.exp" "$fx/openssh.exp" > "$fx/client.err"
		fail "user certificates: sealed"
	fi
fi
kill $upid 2>/dev/null

# compression: -C against OpenSSH's server, text and random bytes each way
awk 'BEGIN { for (i = 0; i < 20000; i++) printf "line %d of the compressed text\n", i }' > "$fx/z.in"
head -c 100000 /dev/urandom >> "$fx/z.in"
want=$(cksum < "$fx/z.in")
got=$(xssh -v -C 127.0.0.1 cat < "$fx/z.in" 2> "$fx/client.err" | cksum)
if [ "$got" = "$want" ] && grep -q "compression zlib@openssh.com in, zlib@openssh.com out" "$fx/client.err"; then
	echo "ok: compression -- -C carries $(wc -c < "$fx/z.in" | tr -d ' ') bytes both ways under zlib@openssh.com"
else
	fail "compression: cksum '$got', wanted '$want'"
fi
got=$(xssh -o Compression=no -v 127.0.0.1 echo plain < /dev/null 2> "$fx/client.err")
if [ "$got" = "plain" ] && ! grep -q "compression zlib" "$fx/client.err"; then
	echo "ok: compression -- Compression no leaves it off"
else
	fail "compression: Compression no read '$got'"
fi

exit $failed
