Output assets/demo.gif
Set Shell "bash"
Set FontSize 14
Set Width 1100
Set Height 480
Set Padding 16
Set TypingSpeed 40ms

Type "node dist/cli.js --help"
Enter
Sleep 1.5s
Type "node demo/run-demo.mjs"
Enter
Sleep 2s
Type 'echo "Exit code: $?"'
Enter
Sleep 2.5s
