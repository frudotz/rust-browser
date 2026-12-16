# How the disk image's window is laid out, for dmgbuild. It is only run to
# make DS_Store, the file Finder reads the layout from, which xtask then puts
# in every image: see README.md here. `defines` come from the command line.
import os

here = defines["here"]  # noqa: F821, dmgbuild provides it
app = defines["app"]  # noqa: F821

format = "UDZO"
filesystem = "HFS+"
files = [app]
symlinks = {"Applications": "/Applications"}
background = os.path.join(here, "background.tiff")

default_view = "icon-view"
show_toolbar = False
show_status_bar = False
show_tab_view = False
show_pathbar = False
show_sidebar = False
show_icon_preview = False
include_icon_view_settings = True
include_list_view_settings = False

# The picture is 660 by 400, and the icons' middles are where it leaves room
# for them, either side of its arrow.
# The window's height counts its title bar, which is 32 high.
window_rect = ((200, 160), (660, 432))
arrange_by = None
icon_size = 112
text_size = 13
label_pos = "bottom"
icon_locations = {
    os.path.basename(app): (180, 196),
    "Applications": (480, 196),
}
