# SPDX-License-Identifier: GPL-3.0-or-later
# Bash completion for the dendro command.

_dendro_completion()
{
    local cur prev='' word command='' subcommand=''
    local -i has_file_argument=0 options_ended=0 index
    local top_options='-h --help -v --version -d --debug'
    local commands='diagnostics manifest repos search updates list'
    local json_options='--json --pretty'

    COMPREPLY=()
    if (( COMP_CWORD < 1 || COMP_CWORD >= ${#COMP_WORDS[@]} )); then
        return 0
    fi
    cur=${COMP_WORDS[COMP_CWORD]}
    if (( COMP_CWORD > 1 )); then
        prev=${COMP_WORDS[COMP_CWORD - 1]}
    fi

    # Scan preceding words to identify either a read-only CLI subcommand or a
    # single local RPM positional argument. Respect an explicit -- marker so
    # filenames beginning with a hyphen stay files.
    for ((index = 1; index < COMP_CWORD; index++)); do
        word=${COMP_WORDS[index]}
        if (( options_ended )); then
            if [[ -z $command ]]; then
                has_file_argument=1
                break
            fi
            continue
        fi
        if [[ -z $command ]]; then
            case "$word" in
                --)
                    options_ended=1
                    ;;
                -*)
                    ;;
                diagnostics|manifest|repos|search|updates|list)
                    command=$word
                    ;;
                *)
                    has_file_argument=1
                    break
                    ;;
            esac
        elif [[ $command == manifest && -z $subcommand ]]; then
            case "$word" in
                --)
                    options_ended=1
                    ;;
                -*)
                    ;;
                *)
                    subcommand=$word
                    ;;
            esac
        elif [[ $word == -- ]]; then
            options_ended=1
        fi
    done

    if (( has_file_argument )); then
        return 0
    fi

    # Subcommand completions.
    if [[ -n $command ]]; then
        if (( options_ended )); then
            return 0
        fi
        case "$command" in
            diagnostics)
                mapfile -t COMPREPLY < <(compgen -W "-h --help $json_options" -- "$cur" || true)
                ;;
            manifest)
                if [[ -z $subcommand ]]; then
                    if [[ $cur == -* ]]; then
                        mapfile -t COMPREPLY < <(compgen -W "-h --help" -- "$cur" || true)
                    else
                        mapfile -t COMPREPLY < <(compgen -W "export -h --help" -- "$cur" || true)
                    fi
                elif [[ $subcommand == export ]]; then
                    if [[ $prev == -o || $prev == --output ]]; then
                        mapfile -t COMPREPLY < <(compgen -f -- "$cur" || true)
                    else
                        mapfile -t COMPREPLY < <(compgen -W "-h --help $json_options -o --output --no-flatpaks --no-rpm-ostree --no-third-party-repos --no-user-rpms" -- "$cur" || true)
                    fi
                fi
                ;;
            repos)
                mapfile -t COMPREPLY < <(compgen -W "-h --help $json_options --enabled-only" -- "$cur" || true)
                ;;
            search)
                if [[ $prev == --limit ]]; then
                    return 0
                fi
                if [[ $cur == -* ]]; then
                    mapfile -t COMPREPLY < <(compgen -W "-h --help $json_options --installed --limit" -- "$cur" || true)
                fi
                ;;
            updates)
                mapfile -t COMPREPLY < <(compgen -W "-h --help $json_options --refresh --security" -- "$cur" || true)
                ;;
            list)
                if [[ $prev == --limit ]]; then
                    return 0
                fi
                if [[ $cur == -* ]]; then
                    mapfile -t COMPREPLY < <(compgen -W "-h --help $json_options --limit" -- "$cur" || true)
                fi
                ;;
        esac
        return 0
    fi

    if (( ! options_ended )) && [[ $cur == -* ]]; then
        mapfile -t COMPREPLY < <(compgen -W "$top_options" -- "$cur" || true)
        return 0
    fi

    # With a blank argument, offer Dendro's top-level options, read-only CLI
    # subcommands, and valid local RPM-file/directory choices.
    if (( ! options_ended )) && [[ -z $cur ]]; then
        mapfile -t COMPREPLY < <(compgen -W "$top_options $commands" -- "$cur" || true)
    elif (( ! options_ended )); then
        mapfile -t COMPREPLY < <(compgen -W "$commands" -- "$cur" || true)
    fi

    # Offer directories for navigation and only files Dendro can open.
    while IFS= read -r word; do
        if [[ -d $word || $word == *.[rR][pP][mM] ]]; then
            COMPREPLY+=("$word")
        fi
    done < <(compgen -f -- "$cur" || true)
}

complete -F _dendro_completion -o filenames dendro
