# Phase 6 fix: wptexturize is not a defense

Live stored XSS run: probe rendered as
token&#8243;><svg onload=alert(1)> and the html oracle called
it text_node, producing a false refuted_candidate. WordPress
wptexturize rewrote the straight quote in the probe suffix to
an entity while leaving the svg tag live.

The oracle now treats a literal opening tag after the token as
tag_breakout, allowing an optional quote or quote entity and
> before the tag. Benign closing tags and fully escaped forms
stay text_node. Provenance names the transformation
wp_texturized.
