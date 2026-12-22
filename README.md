# FAC-FATURA: phishing com ScreenConnect pré-configurado

Análise de uma campanha de phishing que anda a circular em Portugal desde, pelo menos, novembro de 2026. O email chega com o assunto **"FAC-FATURA - Documento Eletrónico"**, faz-se passar por uma empresa portuguesa e o botão "Descarregar Documento" descarrega um instalador do ConnectWise ScreenConnect já configurado para ligar ao servidor do atacante.

O instalador é legítimo e está assinado pela ConnectWise. O que o torna perigoso é a configuração: depois de instalado, o atacante tem acesso remoto total à máquina, sem que ninguém tenha de aceitar a ligação. No VirusTotal só 13 de 66 motores o detetam.

> O ScreenConnect não é malware e a ConnectWise não está envolvida. O abuso está numa conta cloud controlada pelo atacante.

## Conteúdo

| Pasta | O que tem |
|---|---|
| `relatorio/` | Relatório completo em PDF (PT e EN) |
| `yara/` | Regras YARA |
| `sigma/` | Regras Sigma (processo, DNS e registo) |
| `iocs/` | IOCs em CSV, sem neutralização, prontos a importar |

## IOCs principais

| Tipo | Valor |
|---|---|
| Servidor de download | `arianapart[.]screenconnect[.]com` |
| Relay (C2) | `instance-n3c7sj-relay[.]screenconnect[.]com:443` |
| Remetente | `brindarocasiao@gmail[.]com` |
| SHA256 do instalador | `c84615bfca83ebf85c4e48ee2ded23841046f5eaeaab7867d9b601961d6efdf0` |
| Instance ID | `5c482817c9fc6b63` |
| Serviço | `ScreenConnect Client (5c482817c9fc6b63)` |
| Credential Provider | `{6FF59A85-BC37-4CD4-4667-964A6159B2FD}` |

Não bloqueiem o IP para onde os domínios resolvem: é infraestrutura partilhada da ConnectWise e cortava o acesso a clientes legítimos. Bloqueiem os dois domínios acima.

## Regras

**YARA** (`yara/screenconnect_n3c7sj.yar`)

- `MAL_ScreenConnect_FAC_FATURA_Instance_Dec26`: esta instância (relay, chave RSA, instance ID, CLSID).
- `SUSP_ScreenConnect_Client_Dec26`: qualquer cliente ScreenConnect. Serve para procurar onde não devia existir.
- `SUSP_ScreenConnect_Cloud_Relay_Config_Dec26`: configs que apontam para um relay cloud `instance-xxxxxx-relay`.

Testadas contra o `system.config`, o email original e os registos do laboratório. Não disparam nos binários legítimos do ScreenConnect.

**Sigma** (`sigma/`)

- `proc_creation_win_screenconnect_fac_fatura_campaign.yml`: o serviço do ScreenConnect a arrancar com o relay ou a tag da campanha.
- `dns_query_win_screenconnect_fac_fatura_domains.yml`: resolução DNS dos dois domínios.
- `registry_set_screenconnect_credential_provider.yml`: registo de qualquer Credential Provider do ScreenConnect (hunting).

Validadas com o `sigma check` e os testes do repositório SigmaHQ.

## Verificação rápida (PowerShell, como administrador)

```powershell
Get-Service | Where-Object DisplayName -like 'ScreenConnect*'
Test-Path 'C:\Program Files (x86)\ScreenConnect Client (5c482817c9fc6b63)'
Get-WinEvent -LogName Application -ErrorAction SilentlyContinue |
  Where-Object { $_.ProviderName -eq 'ScreenConnect' -and $_.Message -match 'instance-n3c7sj-relay' } |
  Select-Object -First 5 TimeCreated, Id, Message
```

Se algum destes devolver resultado, desliguem a máquina da rede e sigam a secção 9 do relatório.

## Como foi feito

- Extração estática dos componentes e do `system.config` (IDA, dnSpy).
- Cálculo do Instance ID e do CLSID do Credential Provider a partir do código do `ScreenConnect.Core.dll`, validado contra dois casos públicos.
- Execução numa VM Windows 11 isolada, com DNS e HTTPS falsos (INetSim), monitorizada com Procmon, Regshot, Autoruns e Wireshark.

## English

Analysis of an invoice-themed phishing campaign targeting Portuguese organisations since at least November 2026. The lure delivers a legitimate, signed ScreenConnect installer pre-configured for the attacker's cloud instance (`instance-n3c7sj-relay[.]screenconnect[.]com`). Full report in `relatorio/report-fac-fatura-en.pdf`. Rules and IOCs are in the folders above.

## Licença

Regras, scripts e IOCs: MIT (ver `LICENSE`). Relatório: CC BY 4.0.

Isaac Maia · TLP:CLEAR
