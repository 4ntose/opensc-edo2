#!/bin/bash
SOURCE_PATH=${SOURCE_PATH:-..}

EXPORTS=`find "${SOURCE_PATH}" -name "*exports"`

ERRORS=0
for E in $EXPORTS; do
	DUPES=`sort $E | uniq -d`
	NUM_DUPES=`sort $E | uniq -d | wc -l`
	if [ $NUM_DUPES -gt 0 ]; then
		echo "There are $NUM_DUPES duplicate symbols in '$E': $DUPES"
		ERRORS=1
	fi
done

if [[ "$ERRORS" = 1 ]]; then
	echo "There are duplicate symbols"
	exit 1
fi

# With glibc, verify the shared PKCS#11 module's relocations without
# initializing the module or accessing PC/SC. Lazy loading can otherwise
# hide missing libopensc exports until a particular card is used.
module="${BUILD_PATH:-..}/src/pkcs11/.libs/opensc-pkcs11.so"
if [[ -f "$module" ]] && getconf GNU_LIBC_VERSION >/dev/null 2>&1 &&
		command -v ldd >/dev/null; then
	if ! relocations=$(LC_ALL=C ldd -r "$module" 2>&1) ||
			[[ "$relocations" == *"undefined symbol:"* || "$relocations" == *"not found"* ]]; then
		printf '%s\n' "$relocations"
		exit 1
	fi
fi

exit $ERRORS
