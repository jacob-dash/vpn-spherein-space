' Runs sphere-vpn with no console window. Used by the "SphereVPN" scheduled task.
' Waits for node to exit and passes its exit code back, so restart-on-failure works.
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(fso.GetParentFolderName(WScript.ScriptFullName))
logs = sh.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\sphere-vpn"
If Not fso.FolderExists(logs) Then fso.CreateFolder(logs)
sh.CurrentDirectory = dir
cmd = "cmd /c """"C:\Program Files\nodejs\node.exe"" src\server.js >> """ & logs & "\server.log"" 2>&1"""
WScript.Quit sh.Run(cmd, 0, True)
