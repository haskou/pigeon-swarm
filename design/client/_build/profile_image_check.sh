#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: Pigeon Swarm contributors
# Profile image size check (PS-299): encodes the project's own logo and sticker, and a synthetic photo-like worst case, at the
# candidate thumbnail sizes and prints the bytes per format. No network image is used. Reproduce, from the repository root:
#   ./dev sh design/client/_build/profile_image_check.sh
# (ImageMagick 6.9.11 with libwebp 1.2.4 inside the pinned dev image; cold run about 20 seconds.)
ROOT=$(pwd)
set -e
W=/tmp/ux299-img; rm -rf $W; mkdir -p $W; cd $W
LOGO=$ROOT/docs/assets/logo.png
HI=$ROOT/design/stickers/renders/hi.png
# photo-like worst case: fractal plasma with grain (natural texture stand-in; no network images)
mk_photo() { # w h seed out
  convert -seed $3 -size $1x$2 plasma:fractal -blur 0x1.2 -attenuate 0.35 +noise Gaussian -colorspace sRGB -depth 8 $4
}
# graphic samples: logo and sticker on a flat background
mk_graphic() { # src w h out
  convert $1 -background '#383a40' -alpha remove -alpha off -resize $2x$3^ -gravity center -extent $2x$3 $4
}
printf "%-34s %8s %8s %8s %8s %8s\n" "sample" "webp q60" "webp q75" "webp q85" "jpeg q80" "png"
run() { name=$1; src=$2; w=$3; h=$4
  convert $src -strip /tmp/ux299-src.png
  r=""
  for q in 60 75 85; do convert /tmp/ux299-src.png -define webp:method=6 -quality $q $W/o.webp; r="$r $(stat -c%s $W/o.webp)"; done
  convert /tmp/ux299-src.png -quality 80 -sampling-factor 4:2:0 $W/o.jpg; j=$(stat -c%s $W/o.jpg)
  convert /tmp/ux299-src.png $W/o.png; p=$(stat -c%s $W/o.png)
  set -- $r
  printf "%-34s %8s %8s %8s %8s %8s\n" "$name ${w}x${h}" $1 $2 $3 $j $p
}
for sz in 96 128 192 256; do
  mk_graphic $LOGO $sz $sz /tmp/g.png; run "avatar logo" /tmp/g.png $sz $sz
  mk_graphic $HI $sz $sz /tmp/g.png; run "avatar sticker" /tmp/g.png $sz $sz
  mk_photo $sz $sz 7 /tmp/p.png; run "avatar photo-like (worst case)" /tmp/p.png $sz $sz
done
for dim in 390x130 480x160 600x200 768x256 1200x400; do
  w=${dim%x*}; h=${dim#*x}
  convert -size ${w}x${h} gradient:'#4450fc-#1e1f22' /tmp/gr.png
  convert /tmp/gr.png \( $HI -background none -resize x$((h*9/10)) \) -gravity east -geometry +$((w/20))+0 -composite -alpha off /tmp/b.png
  run "banner graphic" /tmp/b.png $w $h
  mk_photo $w $h 11 /tmp/p.png; run "banner photo-like (worst case)" /tmp/p.png $w $h
done
