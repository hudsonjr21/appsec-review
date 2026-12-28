# Mapa OWASP → checklist

Fontes oficiais: <https://owasp.org/Top10/2025/> · <https://owasp.org/Top10/2021/> · <https://owasp.org/API-Security/> · <https://genai.owasp.org/llm-top-10/>
Os números entre colchetes são os itens de `checklist.md`.

## OWASP Top 10 (aplicações web)

| 2025 | Equivale em 2021 | Itens |
|---|---|---|
| A01 Broken Access Control (agora inclui SSRF) | A01 + A10 SSRF | [3, 9, 16, X1, X2, X3] |
| A02 Security Misconfiguration | A05 | [11, 13, 14, 20, 23] |
| A03 Software Supply Chain Failures | A06 Vulnerable and Outdated Components (ampliado) | [21, 22, 24, X4] |
| A04 Cryptographic Failures | A02 | [2, 4, 5] |
| A05 Injection (inclui XSS) | A03 | [6, 7, 10] |
| A06 Insecure Design | A04 | [17, 18, 19, X8] |
| A07 Authentication Failures | A07 Identification and Authentication Failures | [1, 1b, 15, 17] |
| A08 Software or Data Integrity Failures | A08 | [19, X4] |
| A09 Security Logging & Alerting Failures | A09 Security Logging and Monitoring Failures | [8] |
| A10 Mishandling of Exceptional Conditions (novo) | — | [20, X5] |

## OWASP API Security Top 10

| 2023 | 2019 | Pergunta da revisão | Itens |
|---|---|---|---|
| API1 Broken Object Level Authorization | API1 BOLA | Toda rota com ID filtra pelo dono? | [X1] |
| API2 Broken Authentication | API2 Broken User Authentication | Login com rate limit, JWT verificado, reset seguro? | [1, 1b, 12, 17] |
| API3 Broken Object Property Level Authorization | API3 Excessive Data Exposure + API6 Mass Assignment | Entra e sai só o campo permitido? | [X2] |
| API4 Unrestricted Resource Consumption | API4 Lack of Resources & Rate Limiting | Limites de taxa, body, upload, paginação, custo? | [6, 12, 18] |
| API5 Broken Function Level Authorization | API5 BFLA | Usuário comum chama função de admin? | [9] |
| API6 Unrestricted Access to Sensitive Business Flows | (novo) | Fluxo de compra/cadastro/cupom pode ser automatizado? | [19, X8] |
| API7 Server Side Request Forgery | (parte de API8 Injection) | Servidor busca URL do usuário? | [X3] |
| API8 Security Misconfiguration | API7 Security Misconfiguration | CORS, headers, erros, métodos HTTP? | [13, 14, 20] |
| API9 Improper Inventory Management | API9 Improper Assets Management | Versões antigas, staging, docs expostas? | [X6] |
| API10 Unsafe Consumption of APIs | (novo) | Resposta de terceiros validada? | [X7] |
| — | API8 Injection | (no 2023 coberto pelo Top 10 web A05) | [10] |
| — | API10 Insufficient Logging & Monitoring | (no 2023 coberto pelo Top 10 web A09) | [8] |

## OWASP Top 10 para aplicações com LLM (2025)

| 2025 | Pergunta da revisão | Itens |
|---|---|---|
| LLM01 Prompt Injection | Texto de fora consegue dar ordem ao modelo? | [X9] |
| LLM02 Sensitive Information Disclosure · LLM07 System Prompt Leakage | Há segredo ou dado de outro cliente no prompt? | [2, X9] |
| LLM03 Supply Chain · LLM04 Data and Model Poisoning | Modelo, plugin e base de conhecimento vêm de fonte confiável? | [22, X4] |
| LLM05 Improper Output Handling | A resposta vira HTML, SQL ou comando? | [7, 10, X9] |
| LLM06 Excessive Agency | As ferramentas do modelo checam o dono e pedem confirmação? | [X1, X9] |
| LLM08 Vector and Embedding Weaknesses | A busca vetorial filtra pelo dono dos documentos? | [X1] |
| LLM09 Misinformation | Decisão importante depende só da resposta do modelo? | [X9] |
| LLM10 Unbounded Consumption | Há login, rate limit e teto de custo? | [12, X9] |

Use as duas edições do API Top 10: a de 2019 ainda é cobrada em auditorias e entrevistas, e a de 2023 reflete melhor as APIs atuais.
