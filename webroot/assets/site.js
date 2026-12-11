// デモ地域ポータルの共通スクリプト（学習用）
document.addEventListener("DOMContentLoaded", function () {
  var footer = document.getElementById("lab-footer");
  if (footer) {
    footer.textContent = footer.textContent + "（" + new Date().getFullYear() + "）";
  }
});
