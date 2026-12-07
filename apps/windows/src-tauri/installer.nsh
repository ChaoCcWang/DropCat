; 安装前强制结束正在运行的抛猫，避免旧进程占用文件导致覆盖失败；
; 安装完成后立即以当前用户身份重新启动，保持与 macOS pkg postinstall 一致的「kill + 重启」流程。

!macro NSIS_HOOK_PREINSTALL
  nsExec::Exec 'taskkill /F /IM DropCat.exe /T'
  Pop $0
  Sleep 800
!macroend

!macro NSIS_HOOK_POSTINSTALL
  Exec '"$INSTDIR\DropCat.exe"'
!macroend
