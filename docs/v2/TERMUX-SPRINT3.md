# Chimera ARM64 Android test kit

These four test binaries target Android API 28 or newer on ARM64. The official NDK r30 linked PIEs using Bionic and /system/bin/linker64 with 16 KiB LOAD alignment. Only the separate Linux ARM64 builds were run under QEMU. No Android execution result has been recorded.

Extract Chimera-Android.zip on the computer. From the extracted directory, use an authorized ADB connection.

```sh
adb devices -l
adb push chimera-string chimera-argv chimera-alloc chimera-input SHA256SUMS /sdcard/Download/
```

Alternatively copy those five files into Downloads by USB. In Termux, grant storage access when prompted and copy into the executable private home directory.

```sh
termux-setup-storage
mkdir -p "$HOME/chimera-s3"
cd "$HOME/chimera-s3"
cp ~/storage/downloads/{chimera-string,chimera-argv,chimera-alloc,chimera-input,SHA256SUMS} .
sha256sum -c SHA256SUMS
chmod 700 ./chimera-*
./chimera-string hello
echo " status=$?"
./chimera-string world
echo " status=$?"
./chimera-argv 'hello world' --literal
echo "status=$?"
./chimera-alloc x
echo "status=$?"
printf 'abcdefghi' | ./chimera-input one two
echo " status=$?"
```

Check all four hashes before running. Expected string outputs are hello (0) and world (3). The argv case prints `argc=3|hello world|--literal` and writes `fixture stderr` to stderr (37). The allocator prints `sum=10480 argc=2` (37). The input case echoes abcdef (0). These values come from the Linux x86 reference. Unexpected paths can trap with status 125. No host environment is passed to the guest.
