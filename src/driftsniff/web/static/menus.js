/* Escape closes the open panel the keyboard is in, or else the open menus of the shell.

   Every panel of the interface is a details element, so it opens and closes without script: the
   user menu, the phone navigation, the change list's floating Filters panel, a Revoke or Remove
   confirmation, a Mute this path form, a "Why is this rated" reason and the other disclosures. A
   details element has no key of its own to close it. Escape closes the innermost open one that
   holds the focus and puts the focus back on its summary, so a keyboard user is where they
   opened it. With the focus in none of them, Escape closes whichever menu of the shell is open,
   as before (the focus can leave a menu that stays open); a link of the open phone navigation
   counts as inside its toggle, so the focus goes back to Navigation. */
(function () {
  "use strict";

  // the phone navigation is the sibling right after its toggle, not inside it (base.html), so a
  // link of the open navigation counts as inside the toggle: closing it would drop the focus
  function holdsFocus(panel) {
    var focused = document.activeElement;
    if (panel.contains(focused)) {
      return true;
    }
    var next = panel.nextElementSibling;
    return panel.classList.contains("menu-toggle") && next !== null && next.contains(focused);
  }

  function close(panel) {
    var hadFocus = holdsFocus(panel);
    panel.open = false;
    var summary = panel.querySelector("summary");
    if (summary && hadFocus) {
      summary.focus();
    }
  }

  document.addEventListener("keydown", function (event) {
    if (event.key !== "Escape") {
      return;
    }
    var focused = document.activeElement;
    var panel = focused && focused.closest ? focused.closest("details[open]") : null;
    if (panel) {
      close(panel);
      return;
    }
    document.querySelectorAll("details.user-menu[open], details.menu-toggle[open], details.filter-more[open]").forEach(close);
  });
})();
