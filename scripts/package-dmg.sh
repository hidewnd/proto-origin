#!/bin/sh
set -eu
umask 022
project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="$project/dist"
app="$out/ProtoOrigin.app"
codesign --verify --strict --deep "$app"
version=$(/usr/libexec/PlistBuddy -c 'Print CFBundleShortVersionString' "$app/Contents/Info.plist")
case "$(lipo -archs "$app/Contents/MacOS/ProtoOrigin")" in
    *" "*) arch=Universal ;;
    *) arch=$(lipo -archs "$app/Contents/MacOS/ProtoOrigin") ;;
esac
scratch=$(mktemp -d "$out/.dmg-XXXXXXXX")
trap 'case "$scratch" in "$out"/.dmg-*) rm -rf "$scratch" ;; esac' EXIT
mkdir "$scratch/image"
ditto "$app" "$scratch/image/ProtoOrigin.app"
ln -s /Applications "$scratch/image/Applications"
name="ProtoOrigin-$version-macOS-$arch.dmg"
hdiutil create -quiet -format UDZO -fs HFS+ -volname ProtoOrigin -srcfolder "$scratch/image" "$scratch/$name"
hdiutil verify -quiet "$scratch/$name"
mv "$scratch/$name" "$out/$name"
printf 'Verified %s/%s\n' "$out" "$name"
