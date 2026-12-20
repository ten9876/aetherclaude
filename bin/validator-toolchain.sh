# Sourced by the Validator scripts after ac-host.sh. Sets LLVM_CXX, MOC, QT_INC
# and QT_LINK from the host profile; returns 1 if the toolchain is incomplete.
# VALIDATOR_QT and VALIDATOR_LLVM override the profile's prefixes.
_qt="${VALIDATOR_QT:-$TOOL_QT_PREFIX}"
LLVM_CXX="${VALIDATOR_LLVM:-$TOOL_LLVM_PREFIX}/bin/clang++"
MOC=""
for _moc in "$_qt/lib/qt6/moc" "$_qt/share/qt/libexec/moc" "$_qt/bin/moc"; do
    [ -x "$_moc" ] && { MOC="$_moc"; break; }
done
case "$OSTYPE" in
    darwin*)
        # Homebrew Qt ships frameworks.
        QT_INC=(-F"$_qt/lib" -I"$_qt/lib/QtCore.framework/Headers")
        QT_LINK=(-F"$_qt/lib" -framework QtCore)
        _sdk="$(xcrun --show-sdk-path 2>/dev/null)"
        [ -n "$_sdk" ] && QT_INC+=(-isysroot "$_sdk")
        ;;
    *)
        QT_INC=(-fPIC -DQT_CORE_LIB -I"$_qt/include/qt6" -I"$_qt/include/qt6/QtCore")
        QT_LINK=(-lQt6Core)
        ;;
esac
unset _qt _moc _sdk
[ -n "$MOC" ] && [ -x "$LLVM_CXX" ]
