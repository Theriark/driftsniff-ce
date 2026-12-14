/* The caption of a drift line (templates/components/driftline.html).
   A mark's words live in the SVG title and the link's aria-label, which the browser shows as
   a tooltip on pointer hover only. This line writes them under the strip for pointer and
   keyboard users alike: it follows the pointer and the focus, and empties when both leave.
   It is not a live region, so a screen reader is never spoken over; the links still name
   themselves to assistive technology, and the strip without links is a focusable group. */
(function () {
  "use strict";

  document.querySelectorAll(".driftline").forEach(function (line) {
    var strip = line.querySelector(".driftline__strip");
    var caption = line.querySelector(".driftline__caption");
    if (!strip || !caption) {
      return;
    }

    var wordsOf = function (target) {
      var mark = target.closest ? target.closest("a, line, rect") : null;
      if (!mark) {
        return "";
      }
      var title = mark.querySelector("title");
      return mark.getAttribute("aria-label") || (title ? title.textContent : "") || "";
    };

    var show = function (target) {
      caption.textContent = wordsOf(target);
      caption.hidden = !caption.textContent;
    };
    var clear = function () {
      caption.textContent = "";
      caption.hidden = true;
    };
    var left = function (event) {
      return !event.relatedTarget || !strip.contains(event.relatedTarget);
    };

    strip.addEventListener("pointerover", function (event) {
      show(event.target);
    });
    strip.addEventListener("pointerout", function (event) {
      if (left(event)) {
        clear();
      }
    });
    strip.addEventListener("focusin", function (event) {
      show(event.target);
    });
    strip.addEventListener("focusout", function (event) {
      if (left(event)) {
        clear();
      }
    });
  });
})();
