_bandwidthctl_complete() {
    local cur prev cmd
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    cmd="${COMP_WORDS[1]}"
    COMPREPLY=()
    if (( COMP_CWORD == 1 )) || [[ $cmd == help ]]; then
        mapfile -t COMPREPLY < <(compgen -W 'status check doctor limit clear trial enable disable help --json --watch --version' -- "$cur")
    elif [[ $cmd == limit || $cmd == clear ]] && (( COMP_CWORD == 2 )); then
        mapfile -t COMPREPLY < <(compgen -u -- "$cur")
    elif [[ $prev == --duration ]]; then
        mapfile -t COMPREPLY < <(compgen -W '1m 5m 10m 30m' -- "$cur")
    elif [[ $cmd == limit ]]; then
        mapfile -t COMPREPLY < <(compgen -W '--download --upload --duration' -- "$cur")
    elif [[ $cmd == status ]]; then
        mapfile -t COMPREPLY < <(compgen -W '--watch --json' -- "$cur")
    elif [[ $cmd == trial ]]; then
        mapfile -t COMPREPLY < <(compgen -W '--duration' -- "$cur")
    fi
}
complete -F _bandwidthctl_complete bandwidthctl
