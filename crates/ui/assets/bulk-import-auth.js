/* Bulk Import dialogs (/ui/bulk-import and /ui/bulk-import/{id}): the auth
   fieldset shared by New Submission and Edit Submission. */
(function () {
  "use strict";

  /* The auth fieldset of the New / Edit Submission dialogs (G3-20): Client
     ID, Token URL, the JWKS note and Test authentication only apply to
     backend-services authentication, so they fold away while "None" is
     chosen. Without this script every field stays visible. */
  document.querySelectorAll("[data-auth-fieldset]").forEach(function (fieldset) {
    var backend = fieldset.querySelector("[data-auth-backend]");
    if (!backend) return;
    function sync() {
      var chosen = fieldset.querySelector('input[name="auth"]:checked');
      backend.hidden = !chosen || chosen.value !== "backend-services";
    }
    fieldset.addEventListener("change", sync);
    sync();
  });

})();
