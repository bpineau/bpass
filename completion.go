package main

import (
	"errors"
	"io"
)

const bashCompletionScript = `# bash completion for bpass
_bpass_completions() {
  local line=${COMP_LINE:0:COMP_POINT} i c q= val= cmd= n=0 vb=0 in= s e
  COMPREPLY=()
  for ((i = 0; i < ${#line}; i++)); do
    c=${line:i:1}
    if [[ $q == "'" ]]; then
      if [[ $c == "'" ]]; then q=; else val+=$c; fi
    elif [[ $c == \\ ]]; then
      i=$((i + 1))
      if ((i < ${#line})); then val+=${line:i:1}; fi
      in=1
    elif [[ $q == '"' ]]; then
      if [[ $c == '"' ]]; then q=; else val+=$c; fi
    elif [[ $c == [\'\"] ]]; then
      q=$c; in=1; vb=${#val}
    elif [[ $c == [[:space:]] ]]; then
      if [[ -n $in ]]; then
        if ((n == 0)) && [[ $val == *=* ]] && [[ ${val%%=*} =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
          :
        else
          if ((n == 1)); then cmd=$val; fi
          n=$((n + 1))
        fi
      fi
      in=; val=; vb=0
    else
      val+=$c; in=1
      if [[ $c == @ && $COMP_WORDBREAKS == *@* ]]; then
        vb=$((${#val} - 1))
      elif [[ $COMP_WORDBREAKS == *"$c"* ]]; then
        vb=${#val}
      fi
    fi
  done

  if ((n == 1)); then
    for s in init ls show edit rm mv git touchid completion help; do
      [[ $s == "$val"* ]] && COMPREPLY+=("${s:vb}")
    done
    return 0
  fi

  if ((n == 2)) && [[ $cmd == completion ]]; then
    s=bash
    [[ $s == "$val"* ]] && COMPREPLY+=("${s:vb}")
    return 0
  fi

  if ((n == 2)) && [[ $cmd == touchid ]]; then
    for s in enable disable; do
      [[ $s == "$val"* ]] && COMPREPLY+=("${s:vb}")
    done
    return 0
  fi

  if ((n == 2)); then
    case $cmd in
      show|edit|rm|mv|ls|list) ;;
      *) return 0 ;;
    esac
  elif ((n == 3)) && [[ $cmd == mv ]]; then
    :
  else
    return 0
  fi

  while IFS= read -r s; do
    [[ $s == *[[:cntrl:]]* ]] && continue
    [[ $s == "$val"* ]] || continue
    if [[ -n $q ]]; then
      [[ $s == *[\'\"\\\$\` + "`" + `!]* ]] && continue
      COMPREPLY+=("${s:vb}")
    else
      printf -v e '%q' "${s:vb}"
      COMPREPLY+=("$e")
    fi
  done < <(bpass ls 2>/dev/null)
  return 0
}
complete -F _bpass_completions bpass
`

func (a *app) cmdCompletion(args []string) error {
	if len(args) != 1 || args[0] != "bash" {
		return errors.New("usage: bpass completion bash")
	}
	_, err := io.WriteString(a.stdout, bashCompletionScript)
	return err
}
