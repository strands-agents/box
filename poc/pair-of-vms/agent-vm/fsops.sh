#!/bin/sh
mkdir -p /w && mount -t virtiofs work /w
echo "--- MARK cat README"; cat /w/README.md >/dev/null
echo "--- MARK cat README again"; cat /w/README.md >/dev/null
echo "--- MARK cat via symlink"; ln -sf README.md /w/link.md; cat /w/link.md > /dev/null
echo "--- MARK hardlink"; ln -f /w/README.md /w/hard.md; cat /w/hard.md >/dev/null
echo "--- MARK rename dir"; mkdir -p /w/d1; echo x > /w/d1/f; mv /w/d1 /w/d2; cat /w/d2/f >/dev/null
echo "--- MARK done"; rm -rf /w/d2 /w/link.md /w/hard.md
