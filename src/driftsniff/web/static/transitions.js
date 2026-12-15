/* A page change cross-fades the page column (the @view-transition rule at the end of app.css),
   except the page change that follows a form post.

   After a form post the browser loads the answer, mostly through a redirect (Save name to
   /account?done=name, a user added, a role changed, a sign-in or a sign-out). On those page
   changes the browser could give up the cross-fade because the new page was already shown
   ("Transition was aborted because of invalid state. Page already revealed") and reject a
   transition the new page had never been handed, so no handler could take the rejection and it
   reached the console as an uncaught error. So a page change that follows a form post has no
   cross-fade at all, on both sides:

   - the page that posts notes the post when a POST form is submitted (a form that a script
     handles itself, such as an htmx form, cancels the browser's submission and is not noted; a
     GET form, such as the change filters, keeps the cross-fade) and skips the transition when it
     swaps out (pageswap);
   - the page that answers the post finds the note before its body is read and withdraws its own
     opt-in by adding `@view-transition { navigation: none; }` after the rule of app.css, so the
     browser does not start a transition for it either. The note is removed at once, and the
     opt-in comes back when the page is revealed, so a link from it cross-fades again.

   Every other page change keeps the cross-fade. A transition the browser skips still rejects its
   promises, so both events also take them, and a skipped transition stays quiet; one the browser
   aborts after pagereveal, which no page is handed, is taken by name at the end. The script is
   loaded without defer in the head, after the stylesheets: it runs before the body is read and
   its listeners are in place before the first frame of the page. */
(function () {
  "use strict";

  var NOTE = "driftsniff-posted";

  function quiet(transition) {
    [transition.ready, transition.finished, transition.updateCallbackDone].forEach(function (promise) {
      if (promise) {
        promise.catch(function () {});
      }
    });
  }

  function noted() {
    try {
      var value = window.sessionStorage.getItem(NOTE);
      window.sessionStorage.removeItem(NOTE);
      return value === "1";
    } catch (error) {
      return false;
    }
  }

  // the rule that withdraws the opt-in, while it is in force: [sheet, index]
  var withdrawn = null;

  function withdrawOptIn() {
    var sheets = document.styleSheets;
    for (var index = sheets.length - 1; index >= 0; index -= 1) {
      try {
        var sheet = sheets[index];
        var at = sheet.insertRule("@view-transition { navigation: none; }", sheet.cssRules.length);
        withdrawn = [sheet, at];
        return;
      } catch (error) {
        // a sheet of another origin or one without the at-rule support: try the one before
      }
    }
  }

  // once the page is revealed the browser has settled its arrival, so the opt-in comes back
  // and the next page change from here cross-fades again
  function restoreOptIn() {
    if (withdrawn) {
      try {
        withdrawn[0].deleteRule(withdrawn[1]);
      } catch (error) {
        // the sheet changed under it: leave the page without the cross-fade
      }
      withdrawn = null;
    }
  }

  if (noted()) {
    withdrawOptIn();
  }

  var posting = false;

  document.addEventListener("submit", function (event) {
    var form = event.target;
    var method = (event.submitter && event.submitter.getAttribute("formmethod")) || (form && form.method) || "";
    if (event.defaultPrevented || method.toLowerCase() !== "post") {
      return;
    }
    posting = true;
    try {
      window.sessionStorage.setItem(NOTE, "1");
    } catch (error) {
      // without storage the page that answers keeps its opt-in; the skip below still applies
    }
  });

  window.addEventListener("pageswap", function (event) {
    var transition = event.viewTransition;
    if (!transition) {
      return;
    }
    quiet(transition);
    if (posting) {
      transition.skipTransition();
    }
  });

  window.addEventListener("pagereveal", function (event) {
    if (event.viewTransition) {
      quiet(event.viewTransition);
    }
    restoreOptIn();
  });

  // The same race can strike a link: when the new page is shown before the old page's picture
  // is ready, the browser makes the transition only to abort it at once, after pagereveal, so
  // the page is never handed it and nothing can take its rejection. Only that rejection is taken
  // here (the browser's own words for an aborted or skipped transition); every other unhandled
  // rejection still reaches the console.
  window.addEventListener("unhandledrejection", function (event) {
    var reason = event.reason;
    var name = reason && reason.name;
    var message = (reason && reason.message) || "";
    if ((name === "InvalidStateError" || name === "AbortError") && /^Transition was (aborted|skipped)\b/.test(message)) {
      event.preventDefault();
    }
  });
})();
