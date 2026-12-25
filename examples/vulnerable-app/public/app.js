// [VULN-26] XSS: conteúdo do usuário inserido como HTML
async function carregarComentarios() {
  const r = await fetch("/api/comments");
  const lista = await r.json();
  document.getElementById("comentarios").innerHTML = lista.map((c) => `<p>${c.texto}</p>`).join("");
}
localStorage.setItem("token", "eyJhbGciOi..."); // [VULN-27] token em localStorage
