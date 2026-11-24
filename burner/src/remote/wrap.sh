# shellcheck shell=sh
# burner -H runs this on the far end as: sh -c THIS burner-remote NONCE BURNER MODE [--wrap=W] ARG...
# NONCE marks the lines meant for the caller, BURNER is the path of burner there or
# empty for the usual one, MODE is auto (sudo on linux unless root), user (never
# sudo) or doctor (auto, and say what the sudo rule allows). what it finds goes
# to stderr as marked lines, then burner runs with ARG. W is what the run says
# for this script: merge (--merge-output was asked for) and need4 (--report
# or --user, which a burner from before 0.4 does not have), comma-separated.
# with W the client asked for remote protocol 2 (2:NONCE in ARG); a burner
# from before 0.4 gets 1:NONCE instead, and the client hears which
# no single quotes and no backslashes in here: it travels inside single quotes
n=$1
b=$2
m=$3
shift 3
w=""
case ${1:-} in --wrap=*) w=,${1#--wrap=},; shift ;; esac
# burner here runs here: a BURNER_HOST from a profile must not send it on
unset BURNER_HOST
os=$(uname -s)
if [ -z "$b" ]; then
    case $os in
        Darwin) b=/opt/homebrew/bin/burner ;;
        *) b=/usr/local/bin/burner ;;
    esac
fi
if [ ! -x "$b" ]; then
    echo "burner-$n nobin $b" >&2
    exit 125
fi
v=$("$b" --version 2>/dev/null | head -n 1)
u=$(id -u)
s=sudo
if [ "$os" = Darwin ] || [ "$u" = 0 ] || [ "$m" = user ]; then
    s=direct
fi
echo "burner-$n wrap $os $u $s $v" >&2
# 0.4.0 and later speak remote protocol 2: the 2:NONCE stays, and
# --merge-output goes right after the subcommand. an older one gets 1:NONCE
# and no --merge-output (it merges anyway), and --report or --user stop here
if [ -n "$w" ]; then
    # what it speaks, not its version number, so a build between releases
    # counts as what it is. a burner from before 0.4 says no remote_proto
    case $("$b" version --json 2>/dev/null) in
        *remote_proto?:2*) new=1 ;;
        *) new="" ;;
    esac
    if [ -n "$new" ]; then
        echo "burner-$n remote 2" >&2
        case $w in
            *,merge,*)
                c=$1
                shift
                set -- "$c" --merge-output "$@"
                ;;
        esac
    else
        case $w in
            *,need4,*)
                echo "burner-$n tooold $v" >&2
                exit 125
                ;;
        esac
        echo "burner-$n remote 1" >&2
        if [ "${3:-}" = "2:$n" ]; then
            c=$1 r=$2
            shift 3
            set -- "$c" "$r" "1:$n" "$@"
        fi
    fi
fi
# whether sudo runs exactly this burner command line without a password,
# without running it
may() {
    if sudo -n -l "$b" "$@" >/dev/null 2>&1; then
        echo yes
    else
        echo no
    fi
}
if [ "$m" = doctor ] && [ "$s" = sudo ]; then
    echo "burner-$n sudo run $(may run --remote "1:$n" -- true)" >&2
    echo "burner-$n sudo shell $(may shell --remote "1:$n")" >&2
    echo "burner-$n sudo ls $(may ls)" >&2
    echo "burner-$n sudo kill $(may kill burner-000000000000)" >&2
    echo "burner-$n sudo images $(may images)" >&2
    echo "burner-$n sudo log $(may log)" >&2
    echo "burner-$n sudo explain $(may explain)" >&2
    echo "burner-$n sudo doctor $(may "$@")" >&2
    if [ "$(may "$@")" = no ]; then
        s=direct
    fi
fi
if [ "$s" = sudo ]; then
    if [ "$(may "$@")" = no ]; then
        echo "burner-$n nosudo" >&2
        exit 125
    fi
    exec sudo -n "$b" "$@"
fi
exec "$b" "$@"
