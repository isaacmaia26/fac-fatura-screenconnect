/*
    Campanha "FAC-FATURA - Documento Eletronico" (Portugal, nov-dez 2026)
    Instalador ScreenConnect legitimo, configurado para a instancia do atacante.

    Autor: Isaac Maia
    Relatorio completo: README.md
*/

rule MAL_ScreenConnect_FAC_FATURA_Instance_Dec26
{
    meta:
        description = "Detects ScreenConnect installers, configs or installed clients tied to the instance used in the FAC-FATURA phishing campaign"
        author = "Isaac Maia"
        reference = "https://jornalproenca.pt/sobreira-alvito-autarquia-alerta-para-email-fraudulento/"
        date = "2026-12-21"
        hash1 = "c84615bfca83ebf85c4e48ee2ded23841046f5eaeaab7867d9b601961d6efdf0"
        score = 80

    strings:
        $relay1 = "instance-n3c7sj-relay.screenconnect.com" ascii wide nocase
        $relay2 = "n3c7sj-relay" ascii wide nocase
        $web = "arianapart.screenconnect.com" ascii wide nocase
        $tag = "FAC-factura-brindar.ocasiao1" ascii wide nocase
        $clsid = "6FF59A85-BC37-4CD4-4667-964A6159B2FD" ascii wide nocase

        // chave RSA do k= (inicio do blob), URL-encoded e em base64
        $key1 = "BgIAAACkAABSU0ExAAgAAAEAAQAZ8aq1961tv3WN6kBrOL0twCXZfWRfBbgGNZH1FODY%2fmv6" ascii wide
        $key2 = "BgIAAACkAABSU0ExAAgAAAEAAQAZ8aq1961tv3WN6kBrOL0twCXZfWRfBbgGNZH1FODY/mv6" ascii wide

        $id1 = "5c482817c9fc6b63" ascii wide nocase
        $id2 = "ScreenConnect Client (5c482817c9fc6b63)" ascii wide nocase
        $id3 = "sc-5c482817c9fc6b63" ascii wide nocase

    condition:
        any of ($relay*, $key*, $web, $tag, $clsid) or 2 of ($id*)
}

rule SUSP_ScreenConnect_Client_Dec26
{
    meta:
        description = "Detects any ScreenConnect client or installer, useful to hunt for it on hosts where it is not approved"
        author = "Isaac Maia"
        date = "2026-12-21"
        score = 40

    strings:
        $s1 = "ScreenConnect.ApplicationSettings" ascii wide
        $s2 = "ClientLaunchParametersConstraint" ascii wide
        $s3 = "ScreenConnect.ClientService" ascii wide
        $s4 = "ScreenConnect.WindowsCredentialProvider" ascii wide
        $s5 = "ScreenConnect.WindowsAuthenticationPackage" ascii wide
        $s6 = "ScreenConnect Client (" ascii wide

    condition:
        uint16(0) == 0x5a4d and 2 of them
}

rule SUSP_ScreenConnect_Cloud_Relay_Config_Dec26
{
    meta:
        description = "Detects ScreenConnect configs pointing to a cloud relay (instance-xxxxxx-relay.screenconnect.com), often seen in trial account abuse"
        author = "Isaac Maia"
        date = "2026-12-21"
        score = 50

    strings:
        $cfg = "ClientLaunchParametersConstraint" ascii wide
        $relay = /instance-[a-z0-9]{6}-relay\.screenconnect\.com/ ascii wide nocase

    condition:
        $cfg and $relay
}
