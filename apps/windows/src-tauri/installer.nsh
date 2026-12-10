; 安装前强制结束正在运行的抛猫，避免旧进程占用文件导致覆盖失败。
; 安装完成后写入 Windows Defender 防火墙入站放行规则（按机器安装时为管理员权限）：
;   - TCP：局域网监听端口（可能被占用后回退到随机端口），供其他设备直连；
;   - UDP 5353：mDNS/DNS-SD，保证本机能收到其他设备的发现广播与查询响应。
; 卸载时删除这两条规则。安装完成后的启动由 NSIS 模板自带的“运行抛猫”选项处理
; （以当前用户身份启动），不再额外启动以免重复拉起。

!macro NSIS_HOOK_PREINSTALL
  ; 只结束主程序本身，不能加 /T：从应用内拉起安装包时，安装包是主程序的子进程，
  ; taskkill /T 会把安装包自己也一起结束，导致升级中断。
  nsExec::Exec 'taskkill /F /IM DropCat.exe'
  Pop $0
  Sleep 800
!macroend

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="DropCat TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="DropCat mDNS"'
  Pop $0
  nsExec::ExecToLog "netsh advfirewall firewall add rule name=$\"DropCat TCP$\" dir=in action=allow program=$\"$INSTDIR\DropCat.exe$\" enable=yes profile=any protocol=TCP"
  Pop $0
  nsExec::ExecToLog "netsh advfirewall firewall add rule name=$\"DropCat mDNS$\" dir=in action=allow program=$\"$INSTDIR\DropCat.exe$\" enable=yes profile=any protocol=UDP localport=5353"
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="DropCat TCP"'
  Pop $0
  nsExec::ExecToLog 'netsh advfirewall firewall delete rule name="DropCat mDNS"'
  Pop $0
!macroend
