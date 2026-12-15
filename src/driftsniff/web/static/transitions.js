/* A page change cross-fades the page column (the @view-transition rule at the end of app.css).

   The browser may skip that transition, for example when the new page has already been shown
   by the time the transition is ready (seen right after the redirect of a sign-in), and then
   rejects the transition's promises. Nothing waited on them, so each rejection reached the
   console as an error ("Transition was aborted because of invalid state"). The page is fine
   either way: the old page swaps out (pageswap) and the new one is revealed (pagereveal) with
   or without the animation, so both events take the promises and a skipped transition stays
   quiet. The script is loaded without defer in the head so the pagereveal listener is in
   place before the first frame of the new page. */
(function () {
  "use strict";

  function quiet(event) {
    var transition = event.viewTransition;
    if (!transition) {
      return;
    }
    [transition.ready, transition.finished, transition.updateCallbackDone].forEach(function (promise) {
      if (promise) {
        promise.catch(function () {});
      }
    });
  }

  window.addEventListener("pagereveal", quiet);
  window.addEventListener("pageswap", quiet);
})();
