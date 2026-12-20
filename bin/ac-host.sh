# Shared with ac_host.py. The deploy script links each bin file separately.
host_script=${BASH_SOURCE[0]}
while [ -L "$host_script" ]; do
    link=$(readlink "$host_script")
    case "$link" in
        /*) host_script=$link ;;
        *) host_script=$(dirname "$host_script")/$link ;;
    esac
done
host_dir="$(dirname "$host_script")/../config/host"
case "$OSTYPE" in
    darwin*)
        source "$host_dir/macos.env" || return 1
        STAT_MTIME=(-f %m)
        STAT_SIZE=(-f %z)
        SED_IN_PLACE=(-i '')
        ;;
    linux*)
        source "$host_dir/linux.env" || return 1
        STAT_MTIME=(-c %Y)
        STAT_SIZE=(-c %s)
        SED_IN_PLACE=(-i)
        ;;
    *) echo "Unsupported host: $OSTYPE" >&2; return 1 ;;
esac
unset host_script host_dir link
