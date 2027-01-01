#!/bin/sh
# tests/oracle/ipv6.sh -- x-ssh over IPv6, either end, beside OpenSSH.
#
# Usage: X=/path/to/x sh tests/oracle/ipv6.sh [SSHD] [PORT]
#
# SSHD is OpenSSH's server (/usr/sbin/sshd by default), run unprivileged
# with a configuration of its own, and the host must have ::1.  Each
# case is run by x-ssh and by OpenSSH and what they say compared:
#
#   settings   sshd -T's listeners and ssh -G's forwards, for addresses in
#              each family, in brackets and not, and ones that do not read
#   client     a command over ::1, the host key's name in known_hosts;
#              localhost at a server on 127.0.0.1 alone, its second
#              address; -4, -6 and -b; nothing listening; no such host
#   forwards   -L and -D on the loopback in each family and on one alone,
#              to an IPv6 address, by SOCKS 5's IPv6 type; a port taken in
#              one family and in both; -R from the server to ::1; -W
#   server     x-ssh's on each loopback and on every interface: OpenSSH's
#              client by each, the log's lines, -R on both
#              loopbacks, from= with IPv6 ranges, scp and sftp
#   shared     -O conninfo over ::1, and -O cancel closing a forward in
#              both families
set -u
sshd=${1:-/usr/sbin/sshd}
port=${2:-22780}
X=${X:-x}
fx=$(mktemp -d "${TMPDIR:-/tmp}/x-ssh-ipv6.XXXXXX")
kill_tree() {
	[ -n "${1:-}" ] || return 0
	for c in $(ps -axo pid,ppid | awk -v p="$1" '$2 == p { print $1 }'); do kill_tree "$c"; done
	kill "$1" 2>/dev/null
}
dpid= d4pid= xpid= wpid= cpid= npid= n2pid=
trap 'kill $dpid $d4pid $npid $n2pid 2>/dev/null; kill_tree $xpid; kill_tree $wpid; kill_tree $cpid; rm -rf "$fx"' EXIT
ssh-keygen -q -t ed25519 -N '' -f "$fx/hostkey"
ssh-keygen -q -t ed25519 -N '' -C x-ssh-ipv6 -f "$fx/userkey"
cp "$fx/userkey.pub" "$fx/authorized_keys"
conf() {
	printf 'Port %s\nHostKey %s/hostkey\nAuthorizedKeysFile %s/authorized_keys\nPidFile none\nUsePAM no\nStrictModes no\nPerSourcePenalties no\nSubsystem sftp internal-sftp\n' "$1" "$fx" "$fx"
	shift
	for a in "$@"; do printf 'ListenAddress %s\n' "$a"; done
}
conf "$port" ::1 127.0.0.1 > "$fx/both.conf"
"$sshd" -D -e -f "$fx/both.conf" > "$fx/sshd.log" 2>&1 &
dpid=$!
p4=$((port + 1))
conf "$p4" 127.0.0.1 > "$fx/v4.conf"
"$sshd" -D -e -f "$fx/v4.conf" > "$fx/sshd4.log" 2>&1 &
d4pid=$!
user=$(id -un)
home="$fx/home"
mkdir -p "$home"
base="-F none -o BatchMode=yes -o IdentityAgent=none -i $fx/userkey -l $user"
opts="$base -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
# a command given ten seconds: macOS's ssh -6 waits for ever on a port
# only 127.0.0.1 listens on
brief() {
	"$@" & bpid=$!
	( i=0; while [ $i -lt 20 ] && kill -0 $bpid 2>/dev/null; do i=$((i + 1)); sleep 0.5; done; kill $bpid ) > /dev/null 2>&1 &
	wait $bpid 2>/dev/null
}
# the client named first, x-ssh's or OpenSSH's
run() {
	who=$1; shift
	if [ "$who" = x ]; then HOME="$home" "$X" -l ssh -- "$@"; else "$@"; fi
}
# what a program said, without the host key added to /dev/null, the
# launcher's note of a state image, OpenSSH's warning of a key exchange
# that is not post-quantum, its \r, or the system's own "Can't"
said() {
	grep -v -e "^Warning: Permanently added" -e "^x: no current state image" -e "^\*\* " | tr -d "\r" \
		| sed "s/Can't assign requested/Cannot assign requested/"
}
failed=0
fail() {
	echo "FAIL: $1" >&2
	cat "$fx/client.err" >&2
	failed=1
}
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else printf 'said:\n%s\nwanted:\n%s\n' "$2" "$3" > "$fx/client.err"; fail "$1"; fi; }
status() { "$@"; echo "status $?"; }
open_at() { nc -z "$1" "$2" 2>/dev/null && echo open || echo shut; }
waitport() { i=0; while [ "$(open_at "$1" "$2")" = shut ] && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done; }
waitsaid() { i=0; while ! grep -q "$2" "$1" 2>/dev/null && [ $i -lt 120 ]; do i=$((i + 1)); sleep 1; done; }
# which loopbacks a port is open on
loops() { echo "::1 $(open_at ::1 "$1"), 127.0.0.1 $(open_at 127.0.0.1 "$1")"; }
banner() { (sleep 3) | nc -w 3 "$@" 2>/dev/null | head -c 16; }
done_with() { kill_tree $cpid; wait $cpid 2>/dev/null; cpid=; }
waitport ::1 "$port"; waitport 127.0.0.1 "$p4"

# settings
listens() {
	who=$1; shift
	case $who in x) prog=sshd ;; *) prog=$sshd ;; esac
	status run "$who" "$prog" -T -f /dev/null -h "$fx/hostkey" "$@" 2>&1 | said | tr '[:upper:]' '[:lower:]' \
		| sed -e 's/^.* line [0-9]*: /line N: /' | grep -e '^listenaddress' -e '^addressfamily' -e '^bad addr' -e '^line N' -e '^status'
}
for o in "" "AddressFamily=inet" "AddressFamily=inet6" "ListenAddress=::1" "ListenAddress=[::1]:99" "ListenAddress=::" "ListenAddress=0.0.0.0" \
	"ListenAddress=localhost" "ListenAddress=localhost:77" "ListenAddress=[::1" "AddressFamily=bogus"; do
	# shellcheck disable=SC2086
	check "settings -- sshd -T, ${o:-by default}" "$(listens x ${o:+-o $o} -p 2201 -p 2202)" "$(listens o ${o:+-o $o} -p 2201 -p 2202)"
done
check "settings -- sshd -4 with an IPv6 ListenAddress" "$(listens x -4 -o ListenAddress=::1)" "$(listens o -4 -o ListenAddress=::1)"
given() {
	who=$1; shift
	status run "$who" ssh -G -F none "$@" 2>&1 | said \
		| sed -e 's/^.*line [0-9]*: //' | grep -e '^hostname ' -e '^[a-z]*forward ' -e '^addressfamily' -e '^bindaddress ' -e '^proxyjump ' -e '^Bad ' -e '^status ' | sort
}
for a in "::1" "u@::1" "[::1]" "-6 -b ::1 h" "-L [::1]:80:[::1]:81 h" "-L 80:[fe80::1%lo0]:81 h" "-D [::1]:80 h" "-R [::]:80 h" \
	"-R [::1]:80:[::1]:81 h" "-L /s:[::1]:80 h" "-J u@[::1]:22 h" "-L ::1/80/::1/81 h" "-L 80:::1:81 h" "-D ::1:80 h" "ssh://[::1]:77"; do
	# shellcheck disable=SC2086
	check "settings -- ssh -G $a" "$(given x $a)" "$(given o $a)"
done

# client
ask() {
	who=$1; shift
	if [ "$who" = x ]; then status run x ssh $opts "$@" < /dev/null 2>&1; else status brief ssh $opts "$@" < /dev/null 2>&1; fi | said
}
both() { label=$1; shift; check "$label" "$(ask x "$@")" "$(ask o "$@")"; }
where='echo $SSH_CONNECTION | awk "{ print \$1, \"to\", \$3, \$4 }"; exit 3'
both "client -- a command over ::1" -p "$port" ::1 "$where"
check "client -- SSH_CONNECTION over ::1" "$(ask x -p "$port" ::1 "$where")" "$(printf '::1 to ::1 %s\nstatus 3' "$port")"
both "client -- localhost, its first address" -p "$port" localhost "$where"
check "client -- localhost where 127.0.0.1 alone listens" "$(ask x -p "$p4" localhost "$where")" "$(printf '127.0.0.1 to 127.0.0.1 %s\nstatus 3' "$p4")"
both "client -- -4 localhost" -4 -p "$port" localhost "$where"
both "client -- -6 localhost" -6 -p "$port" localhost "$where"
check "client -- -6 localhost where 127.0.0.1 alone listens" "$(ask x -6 -p "$p4" localhost "$where")" \
	"$(printf 'ssh: connect to host localhost port %s: Connection refused\nstatus 255' "$p4")"
both "client -- -4 ::1" -4 -p "$port" ::1 "$where"
both "client -- -b ::1" -b ::1 -p "$port" ::1 "$where"
both "client -- -b 127.0.0.1 to ::1" -b 127.0.0.1 -p "$port" ::1 "$where"
both "client -- -b an address not held" -b 2001:db8::1 -p "$port" ::1 "$where"
both "client -- nothing listening on ::1" -p "$p4" ::1 true
both "client -- no such host" -p "$port" no-such-host.invalid true
for w in x o; do
	# shellcheck disable=SC2086
	run $w ssh $base -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$fx/known.$w" -o HashKnownHosts=no -o UpdateHostKeys=no -p "$port" ::1 true < /dev/null > /dev/null 2>&1
done
check "client -- the host key's name in known_hosts" "$(cat "$fx/known.x")" "$(cat "$fx/known.o")"

# forwards: this client's listeners, each with OpenSSH's beside it
f1=$((port + 2)); f2=$((port + 3)); f3=$((port + 4)); f4=$((port + 5)); f5=$((port + 6)); f6=$((port + 7))
nc -l 127.0.0.1 "$f4" < /dev/null > /dev/null 2>&1 & npid=$!
nc -l 127.0.0.1 "$f5" < /dev/null > /dev/null 2>&1 & n2pid=$!
forwards() {
	# shellcheck disable=SC2086
	run "$1" ssh $opts -p "$port" -N -L "$f1:[::1]:$port" -L "[::1]:$f2:localhost:$p4" -D "$f3" -L "$f4:[::1]:$port" -L "127.0.0.1:$f5:[::1]:$port" \
		-R "$f6:[::1]:$port" ::1 < /dev/null > "$fx/fwd.$1" 2>&1 &
	cpid=$!
	waitport ::1 "$f6"
	echo "-L $(loops "$f1"); to ::1: $(banner ::1 "$f1") $(banner 127.0.0.1 "$f1")"
	echo "-L [::1] $(loops "$f2"); to localhost's second address: $(banner ::1 "$f2")"
	echo "-D $(loops "$f3"); SOCKS 5 to ::1: $(banner -X 5 -x "127.0.0.1:$f3" ::1 "$port")"
	echo "-L a port taken on 127.0.0.1: ::1 $(open_at ::1 "$f4")"
	echo "-R to ::1: $(banner ::1 "$f6") $(banner 127.0.0.1 "$f6")"
	done_with
	said < "$fx/fwd.$1"
}
ours=$(forwards x); sleep 1; theirs=$(forwards o)
check "forwards -- listeners, destinations and ports taken, as OpenSSH's client" "$ours" "$theirs"
printf '%s\n' "$ours" | sed 's/^/    /'
kill $npid $n2pid 2>/dev/null; npid= n2pid=
for w in x o; do
	# shellcheck disable=SC2086
	check "forwards -- -W [::1], $w" "$( (sleep 2) | run $w ssh $opts -p "$port" -W "[::1]:$port" ::1 2>/dev/null | head -c 16)" "SSH-2.0-OpenSSH_"
done

none_had() { status run "$1" ssh $opts -p "$port" -L "127.0.0.1:$port:h:1" -L "[::1]:$port:h:1" ::1 'echo on' < /dev/null 2>&1 | said; }
check "forwards -- none to be had, said once, the command run" "$(none_had x)" "$(none_had o)"
mkdir -p "$fx/bin"
printf '#!/bin/sh\nHOME="%s" exec "%s" -l ssh -- ssh "$@"\n' "$home" "$X" > "$fx/bin/ssh"
chmod +x "$fx/bin/ssh"
printf 'BatchMode yes\nIdentityFile %s/userkey\nUser %s\nPort %s\nStrictHostKeyChecking no\nUserKnownHostsFile /dev/null\n' "$fx" "$user" "$port" > "$fx/jump.conf"
check "forwards -- -J [::1], to ::1" "$(HOME="$home" PATH="$fx/bin:$PATH" "$X" -l ssh -- ssh -F "$fx/jump.conf" -J '[::1]' ::1 'echo by a hop' < /dev/null 2>&1 | tail -1)" "by a hop"

# server
xp=$((port + 10))
xserver() {
	SHELL=/bin/sh "$X" -l ssh -- sshd -D -e -f /dev/null -h "$fx/hostkey" -o AuthorizedKeysFile="$fx/xkeys" -o PidFile=none \
		-o PasswordAuthentication=no -o 'Subsystem=sftp internal-sftp' "$@"
}
cp "$fx/authorized_keys" "$fx/xkeys"
xserver -p "$xp" -o ListenAddress=localhost > "$fx/x.log" 2>&1 &
xpid=$!
waitsaid "$fx/x.log" "listening on 127.0.0.1 port $xp"
waitsaid "$fx/x.log" "listening on ::1 port $xp"
oask() { ssh $opts "$@" < /dev/null 2>&1 | said; }
check "server -- OpenSSH's client by ::1" "$(oask -p "$xp" ::1 'echo in')" in
check "server -- OpenSSH's client by 127.0.0.1" "$(oask -p "$xp" 127.0.0.1 'echo in')" in
check "server -- x-ssh's client by ::1" "$(ask x -p "$xp" ::1 'echo in')" "$(printf 'in\nstatus 0')"
check "server -- the log names the address" "$(grep -c "Accepted publickey for $user from ::1 port [0-9]* ssh2" "$fx/x.log")" 2
fr=$((port + 11)); fl=$((port + 12))
# shellcheck disable=SC2086
ssh $opts -p "$xp" -N -R "$fr:[::1]:$port" -L "$fl:[::1]:$port" ::1 < /dev/null > "$fx/rfwd" 2>&1 &
cpid=$!
waitport ::1 "$fr"
check "server -- -R on each loopback" "$(loops "$fr")" "::1 open, 127.0.0.1 open"
check "server -- -R and -L carried to ::1" "$(banner ::1 "$fr") $(banner 127.0.0.1 "$fr") $(banner ::1 "$fl")" "SSH-2.0-OpenSSH_ SSH-2.0-OpenSSH_ SSH-2.0-OpenSSH_"
done_with
key=$(cat "$fx/userkey.pub")
for from in "::1" "::/64" "::1/64" "2001:db8::/32" "!::1,*" "127.0.0.0/8" "0:0:0:0:0:0:0:1" "::1/128,10.0.0.0/8"; do
	printf 'from="%s" %s\n' "$from" "$key" > "$fx/xkeys"
	cp "$fx/xkeys" "$fx/authorized_keys"
	in_by() { oask -p "$1" ::1 echo in | grep -c '^in$'; }
	check "server -- from=\"$from\" by ::1, as OpenSSH's sshd" "$(in_by "$xp")" "$(in_by "$port")"
done
printf '%s\n' "$key" > "$fx/xkeys"; cp "$fx/xkeys" "$fx/authorized_keys"
echo carried > "$fx/sent"
copts="-F none -o BatchMode=yes -o IdentityAgent=none -i $fx/userkey -o User=$user -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
for w in x o; do
	rm -f "$fx/got"
	# shellcheck disable=SC2086
	run $w scp $copts -P "$port" "$fx/sent" "[::1]:$fx/got" > "$fx/client.err" 2>&1 < /dev/null
	check "server -- scp to [::1], $w" "$(cat "$fx/got" 2>/dev/null)" carried
	rm -f "$fx/got"
	# shellcheck disable=SC2086
	echo "put $fx/sent $fx/got" | run $w sftp -b - $copts -P "$xp" "[::1]" > "$fx/client.err" 2>&1
	check "server -- sftp to x-ssh at [::1], $w" "$(cat "$fx/got" 2>/dev/null)" carried
done
wp=$((port + 13))
xserver -p "$wp" > "$fx/w.log" 2>&1 &
wpid=$!
waitsaid "$fx/w.log" "listening on 0.0.0.0 port $wp"
waitsaid "$fx/w.log" "listening on :: port $wp"
check "server -- every interface by default, in both families" "$(loops "$wp") $(grep -c 'Server listening on' "$fx/w.log")" "::1 open, 127.0.0.1 open 2"
kill_tree $wpid; wpid=

# shared
cm="$fx/cm"; fs=$((port + 14))
shared() {
	# shellcheck disable=SC2086
	run "$1" ssh $opts -p "$port" -M -S "$cm" -N ::1 < /dev/null > "$fx/master" 2>&1 &
	cpid=$!
	i=0; while ! [ -S "$cm" ] && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
	ssh -F none -S "$cm" -O conninfo ::1 2>&1 | said | grep '^  tcp' | sed 's/::1:[0-9]* /::1:P /'
	ssh -F none -S "$cm" -O forward -L "$fs:[::1]:$port" ::1 2>&1 | said
	echo "forwarded: $(loops "$fs"), $(banner 127.0.0.1 "$fs")"
	ssh -F none -S "$cm" -O cancel -L "$fs:[::1]:$port" ::1 2>&1 | said
	echo "cancelled: $(loops "$fs")"
	done_with; rm -f "$cm"
}
ours=$(shared x); sleep 1; theirs=$(shared o)
check "shared -- conninfo, a forward and its cancel over ::1, as OpenSSH's master" "$ours" "$theirs"
printf '%s\n' "$ours" | sed 's/^/    /'

exit $failed
