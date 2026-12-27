_rbw_dequote() {
  local word="$1" char i
  REPLY="" open_quote="" quote_start=0

  for (( i=0; i < ${#word}; i++ )); do
    char="${word:i:1}"
    if [[ "$char" == "$open_quote" ]]; then
      open_quote=""
      quote_start=0
    elif [[ "$open_quote" == "'" ]]; then
      REPLY+="$char"
    elif [[ "$char" == "\\" ]]; then
      if [[ "$open_quote" == '"' ]] && [[ "${word:i+1:1}" != [\"\\\$\`] ]]; then
        REPLY+="$char"
      else
        (( i++ ))
        REPLY+="${word:i:1}"
      fi
    elif [ -z "$open_quote" ] && [[ "$char" == [\"\'] ]]; then
      open_quote="$char"
      quote_start=${#REPLY}
    else
      REPLY+="$char"
    fi
  done
}

_rbw_quote() {
  local word="$1" special=$' \t!"#$&\'()*,;<>?[\\]^`{|}~' char i
  REPLY=""

  case "$2" in
    \')
      REPLY="${word//\'/\'\\\'\'}"
      ;;
    \")
      word="${word//\\/\\\\}"
      word="${word//\"/\\\"}"
      word="${word//\$/\\\$}"
      REPLY="${word//\`/\\\`}"
      ;;
    *)
      for (( i=0; i < ${#word}; i++ )); do
        char="${word:i:1}"
        if [[ "$special" == *"$char"* ]]; then
          REPLY+="\\"
        fi
        REPLY+="$char"
      done
      ;;
  esac
}

_rbw_wrapper() {
  local cur prev folder opts opt res name user
  local REPLY open_quote quote_start
  COMPREPLY=()

  if [[ "${COMP_WORDS[1]}" == "get" ]] && [[ $COMP_CWORD -gt 1 ]]; then
    for (( i=2; i < COMP_CWORD; i++ )); do
      case "${COMP_WORDS[i]}" in
        --folder|-f|--field)
          (( i++ ))
          if [ "${COMP_WORDS[i]}" == "=" ]; then
            (( i++ ))
          fi
          ;;
        -*)
          ;;
        *)
          if [ -z "$name" ]; then
            _rbw_dequote "${COMP_WORDS[i]}"
            name="$REPLY"
          else
            user="${COMP_WORDS[i]}"
            break
          fi
          ;;
      esac
    done

    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    for (( i=2; i < ${#COMP_WORDS[@]}; i++ )); do
      if [[ "${COMP_WORDS[i-2]}" == "--folder" ]] && [[ "${COMP_WORDS[i-1]}" == "=" ]]; then
        folder="${COMP_WORDS[i]}"
        if [[ $i -eq $COMP_CWORD ]]; then
          prev="--folder"
        fi
      elif [[ "${COMP_WORDS[i-1]}" == "--folder" ]] && [[ "${COMP_WORDS[i]}" == "=" ]]; then
        folder=""
        if [[ $i -eq $COMP_CWORD ]]; then
          prev="--folder"
          cur=""
        fi
      elif [[ "${COMP_WORDS[i-1]}" == "--folder" ]]; then
        folder="${COMP_WORDS[i]}"
      fi
    done

    _rbw_dequote "$folder"
    folder="$REPLY"
    _rbw_dequote "$cur"
    cur="$REPLY"

    if [[ "$prev" == --folder ]]; then
      # rbw get --folder $folder
      res=$(
        rbw list --fields folder 2>/dev/null \
          | awk 'NF && !a[$0]++' 2>/dev/null
      )
    elif [[ "$prev" != --field ]]; then
      if [ -z "$name" ]; then
        # rbw get ... $cur
        res=$(
          rbw list --fields name,folder 2>/dev/null \
            | folder="$folder" awk -F'\t' '$1 != "" && (ENVIRON["folder"] == "" || $2 == ENVIRON["folder"]) {print $1}' 2>/dev/null
        )
      elif [ -z "$user" ]; then
        # rbw get ... name $cur
        res=$(
          rbw list --fields name,folder,user 2>/dev/null \
            | name="$name" folder="$folder" awk -F'\t' '$1 == ENVIRON["name"] && (ENVIRON["folder"] == "" || $2 == ENVIRON["folder"]) {print $3}' 2>/dev/null
        )
      fi
    else
      _rbw "$@"
      return
    fi

    if [[ "$cur" == -* ]]; then
      res=$'-f\n--field\n--full\n--raw\n--clipboard\n-i\n--ignorecase\n-h\n--help\n'"$res"
      if [ -z "$folder" ]; then
        res=$'--folder\n'"$res"
      fi
    fi

    mapfile -t opts <<< "$res"
    for opt in "${opts[@]}"; do
      if [ -n "$opt" ] && [[ "$opt" == "$cur"* ]]; then
        _rbw_quote "${opt:quote_start}" "$open_quote"
        COMPREPLY+=("$REPLY")
      fi
    done
    return 0
  else
    _rbw "$@"
  fi
}

if [[ "${BASH_VERSINFO[0]}" -eq 4 && "${BASH_VERSINFO[1]}" -ge 4 || "${BASH_VERSINFO[0]}" -gt 4 ]]; then
    complete -F _rbw_wrapper -o nosort -o bashdefault -o default rbw
else
    complete -F _rbw_wrapper -o bashdefault -o default rbw
fi
