# SPDX-License-Identifier: GPL-2.0-only
param(
    [Parameter(Mandatory)][string]$SdkRoot,
    [Parameter(Mandatory)][string]$NdkRoot,
    [Parameter(Mandatory)][string]$JdkRoot,
    [Parameter(Mandatory)][string]$Keystore,
    [Parameter(Mandatory)][string]$KeyAlias,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$BuildToolsVersion = '37.0.0'
)

$ErrorActionPreference = 'Stop'

function Invoke-Tool([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Program exited with code $LASTEXITCODE"
    }
}

if (-not $env:DUCKDROID_JNI_KEY_PASS) {
    throw 'Set DUCKDROID_JNI_KEY_PASS for the supplied test key.'
}
$buildTools = Join-Path $SdkRoot "build-tools\$BuildToolsVersion"
$androidJar = Join-Path $SdkRoot 'platforms\android-35\android.jar'
$llvm = Join-Path $NdkRoot 'toolchains\llvm\prebuilt\windows-x86_64'
$java = Join-Path $JdkRoot 'bin\java.exe'
$javac = Join-Path $JdkRoot 'bin\javac.exe'
$ndkClang = Join-Path $llvm 'bin\clang.exe'
$aapt2 = Join-Path $buildTools 'aapt2.exe'
$zipalign = Join-Path $buildTools 'zipalign.exe'
$d8 = Join-Path $buildTools 'lib\d8.jar'
$apksigner = Join-Path $buildTools 'lib\apksigner.jar'
$tools = @($java, $javac, $androidJar, $ndkClang, $aapt2, $zipalign, $d8, $apksigner, $Keystore)
foreach ($tool in $tools) {
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) {
        throw "Missing build input $tool"
    }
}

$work = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$classes = (New-Item -ItemType Directory -Path (Join-Path $work 'classes')).FullName
$dex = (New-Item -ItemType Directory -Path (Join-Path $work 'dex')).FullName
$unsigned = Join-Path $work 'unsigned.apk'
$aligned = Join-Path $work 'aligned.apk'
$signed = Join-Path $work 'fixture.apk'
$library = Join-Path $work 'libduckjnifixture.so'
$sources = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Recurse -Filter '*.java' -File |
    Sort-Object FullName | ForEach-Object FullName)
$vm = @('-Xmx128m', '-XX:+UseSerialGC', '-XX:ActiveProcessorCount=1', '-Xint')
$javacVm = @($vm | ForEach-Object { "-J$_" })
$sysroot = Join-Path $llvm 'sysroot'

Invoke-Tool $javac ($javacVm + @('--release', '8', '-encoding', 'UTF-8', '-Xlint:all,-options', '-Werror',
    '-classpath', $androidJar, '-d', $classes) + $sources)
$classFiles = @(Get-ChildItem -LiteralPath $classes -Recurse -Filter '*.class' -File |
    Sort-Object FullName | ForEach-Object FullName)
Invoke-Tool $java ($vm + @('-cp', $d8, 'com.android.tools.r8.D8', '--min-api', '23',
    '--lib', $androidJar, '--output', $dex) + $classFiles)
Invoke-Tool $ndkClang @('--target=aarch64-linux-android23', "--sysroot=$sysroot",
    '-std=c11', '-shared', '-fPIC', '-O2', '-fvisibility=hidden', '-Wall', '-Wextra', '-Werror',
    '-Wl,--no-undefined', '-Wl,--build-id=sha1', '-Wl,-soname,libduckjnifixture.so',
    '-o', $library, (Join-Path $PSScriptRoot 'duckjnifixture.c'))
Invoke-Tool $aapt2 @('link', '-I', $androidJar, '--manifest',
    (Join-Path $PSScriptRoot 'AndroidManifest.xml'), '-o', $unsigned)

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [System.IO.Compression.ZipFile]::Open($unsigned, [System.IO.Compression.ZipArchiveMode]::Update)
try {
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $archive, (Join-Path $dex 'classes.dex'), 'classes.dex') | Out-Null
    [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $archive, $library, 'lib/arm64-v8a/libduckjnifixture.so') | Out-Null
}
finally {
    $archive.Dispose()
}

Invoke-Tool $zipalign @('-f', '4', $unsigned, $aligned)
Invoke-Tool $java ($vm + @('-jar', $apksigner, 'sign', '--ks', $Keystore,
    '--ks-key-alias', $KeyAlias, '--ks-pass', 'env:DUCKDROID_JNI_KEY_PASS',
    '--v4-signing-enabled', 'false', '--out', $signed, $aligned))
Invoke-Tool $java ($vm + @('-jar', $apksigner, 'verify', '--verbose', '--print-certs', $signed))
Invoke-Tool $zipalign @('-c', '4', $signed)
Invoke-Tool (Join-Path $buildTools 'aapt.exe') @('dump', 'badging', $signed)
Write-Output $signed
