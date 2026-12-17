#!/usr/bin/env bash
shopt -s dotglob nullglob

for dir in "$HOME"/*; do
  [[ -d "$dir" && ! -L "$dir" && -r "$dir" && -x "$dir" ]] || continue

  if result=$(du -shx "$dir" 2>/dev/null); then
    printf '%s\t%s\n' "${result%%$'\t'*}" "${dir##*/}"
  else
    size=${result%%$'\t'*}
    case "$size" in
      ''|0|0B) continue ;;
    esac
    printf '%s\t%s（部分统计）\n' "$size" "${dir##*/}"
  fi
done | sort -hr
