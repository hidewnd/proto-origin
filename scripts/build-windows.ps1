# 在项目的 Windows 构建机上生成 x64 便携包，应用和 stdio 桥接始终放在同一目录。
$ErrorActionPreference = 'Stop'
$project = Split-Path $PSScriptRoot -Parent
$manifest = Join-Path $project 'src-tauri/Cargo.toml'
$target = 'x86_64-pc-windows-msvc'
cargo build --locked --release --manifest-path $manifest --target $target --bins
if ($LASTEXITCODE -ne 0) { throw 'Windows x64 build failed.' }
$metadata = cargo metadata --locked --no-deps --format-version 1 --manifest-path $manifest
if ($LASTEXITCODE -ne 0) { throw 'Could not read Cargo metadata.' }
$metadata = $metadata | ConvertFrom-Json
$version = ($metadata.packages | Where-Object name -eq 'protoorigin').version
$release = Join-Path $metadata.target_directory "$target/release"
$out = New-Item -ItemType Directory -Force -Path (Join-Path $project 'dist')
$archive = Join-Path $out.FullName "ProtoOrigin-$version-Windows-x64.zip"
Compress-Archive -LiteralPath (Join-Path $release 'protoorigin.exe'), (Join-Path $release 'protoorigin-mcp.exe') -DestinationPath $archive -Force
Write-Output "Built $archive"
