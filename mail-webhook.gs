// Janusia OTP mail — Google Apps Script
// 1) script.google.com -> New project -> ye poora code paste karo
// 2) SECRET pehle se bhara hua hai (worker ke MAIL_SECRET jaisa) — mat badlo
// 3) Run -> doPost ek baar chalao -> "Review permissions" -> Allow (mail bhejne ki permission)
// 4) Deploy -> New deployment -> Web app -> Execute as: Me, Who has access: Anyone -> Deploy
// Mail na mile to: Gmail ka Spam / Promotions dekho + yahan script ka URL browser mein kholo (limit bachi dikhegi). Code badalne par har baar Deploy > Manage deployments > Edit > New version
// 5) Jo URL mile (.../exec) wahi worker.js ke MAIL_WEBHOOK mein daalo
const SECRET = "SITARAM1018jashishJAH";
function doPost(e) {
  try {
    const d = JSON.parse(e.postData.contents);
    if (d.secret !== SECRET) return ContentService.createTextOutput("denied");
    if (!/^[a-z0-9.]+@gmail\.com$/i.test(String(d.to || ""))) return ContentService.createTextOutput("bad");
    if (MailApp.getRemainingDailyQuota() < 1) return ContentService.createTextOutput("err");   // aaj ki mail limit khatam
    MailApp.sendEmail({ to: d.to, subject: String(d.subject || "Janusia"), htmlBody: String(d.html || ""), name: "Janusia" });
    return ContentService.createTextOutput("ok");
  } catch (err) { return ContentService.createTextOutput("err"); }
}
function doGet() { return ContentService.createTextOutput("Janusia mail webhook live · aaj ki mail limit bachi: " + MailApp.getRemainingDailyQuota()); }
