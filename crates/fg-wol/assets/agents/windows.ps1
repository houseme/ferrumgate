# FerrumGate Wake-on-LAN Agent (Windows PowerShell)
# Copyright (c) FerrumGate Contributors. Derivative of Gately WoL agent (Apache-2.0).
# Licensed under the Apache License, Version 2.0.
#
# Install: Run as Administrator; register as a SYSTEM scheduled task at startup.
# Config:  %ProgramData%\FerrumGateAgent\config.env (ACL restricted to SYSTEM & Administrators)
# Logs:    %ProgramData%\FerrumGateAgent\agent.log

param(
    [string]$ServerUrl = $env:FERRUMGATE_SERVER,
    [string]$AgentToken = $env:FERRUMGATE_TOKEN,
    [string]$ClientId = $env:FERRUMGATE_CLIENT_ID,
    [string]$ConfigFile = "$env:ProgramData\FerrumGateAgent\config.env",
    [string]$LogFile = "$env:ProgramData\FerrumGateAgent\agent.log"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-AgentLog {
    param([string]$Level, [string]$Message)
    $dir = Split-Path -Parent $LogFile
    if ($dir -and -not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    Add-Content -Path $LogFile -Value "$ts [$Level] $Message"
}

if ((-not $ServerUrl -or -not $AgentToken) -and (Test-Path $ConfigFile)) {
    foreach ($line in Get-Content -Path $ConfigFile) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
        $idx = $trimmed.IndexOf('=')
        if ($idx -lt 1) { continue }
        $k = $trimmed.Substring(0, $idx).Trim()
        $v = $trimmed.Substring($idx + 1).Trim().Trim('"').Trim("'")
        switch ($k) {
            'FERRUMGATE_SERVER'    { if (-not $ServerUrl) { $ServerUrl = $v } }
            'FERRUMGATE_TOKEN'     { if (-not $AgentToken) { $AgentToken = $v } }
            'FERRUMGATE_CLIENT_ID' { if (-not $ClientId) { $ClientId = $v } }
        }
    }
}

if (-not $ServerUrl -or -not $AgentToken) {
    Write-AgentLog 'ERROR' 'Missing FERRUMGATE_SERVER or FERRUMGATE_TOKEN.'
    exit 1
}

if (-not $ClientId) {
    $ClientId = "$env:COMPUTERNAME-$([Environment]::OSVersion.VersionString.GetHashCode())"
}

$ServerUrl = $ServerUrl.TrimEnd('/')
$PollUrl = "$ServerUrl/api/wol/public/agent/poll"
$AckUrlBase = "$ServerUrl/api/wol/public/agent/ack"
$BackoffSec = 5
$MaxBackoffSec = 60

function Invoke-PowerAction {
    param([string]$Action)
    switch ($Action) {
        'shutdown' {
            Write-AgentLog 'INFO' 'Executing shutdown'
            & shutdown.exe /s /t 0 /f
        }
        'reboot' {
            Write-AgentLog 'INFO' 'Executing reboot'
            & shutdown.exe /r /t 0 /f
        }
        'sleep' {
            Write-AgentLog 'INFO' 'Executing sleep (suspend to RAM)'
            try {
                Add-Type -AssemblyName System.Windows.Forms
                $ok = [System.Windows.Forms.Application]::SetSuspendState(
                    [System.Windows.Forms.PowerState]::Suspend, $false, $false
                )
                if (-not $ok) {
                    Write-AgentLog 'ERROR' 'Suspend failed: sleep may be disabled on this Windows host'
                }
            } catch {
                Write-AgentLog 'ERROR' "Suspend failed (sleep may be disabled): $($_.Exception.Message)"
            }
        }
        default {
            Write-AgentLog 'WARN' "Ignoring unsupported action: $Action"
        }
    }
}

Write-AgentLog 'INFO' "FerrumGate WoL agent starting (client=$ClientId)"

$Headers = @{
    'Authorization'  = "Bearer $AgentToken"
    'X-Agent-Client' = $ClientId
}

while ($true) {
    try {
        $resp = Invoke-WebRequest -Method Post -Uri $PollUrl -Headers $Headers -TimeoutSec 35 -UseBasicParsing
        $body = ($resp.Content | Out-String).Trim()
        $BackoffSec = 5

        if ($body -eq 'noop' -or -not $body) {
            continue
        }

        $parts = $body -split '\s+'
        if ($parts.Length -eq 3 -and $parts[0] -eq 'cmd') {
            $cmdId = $parts[1]
            $action = $parts[2]

            if ($cmdId -notmatch '^[A-Za-z0-9_-]+$') {
                Write-AgentLog 'WARN' "Rejected malformed command id"
                continue
            }
            if ($action -notin @('shutdown', 'reboot', 'sleep')) {
                Write-AgentLog 'WARN' "Rejected unknown action: $action"
                continue
            }

            $ackUri = "$AckUrlBase?id=$cmdId"
            try {
                $ackResp = Invoke-WebRequest -Method Post -Uri $ackUri -Headers $Headers -TimeoutSec 10 -UseBasicParsing
                if ($ackResp.StatusCode -ge 200 -and $ackResp.StatusCode -lt 300) {
                    Invoke-PowerAction -Action $action
                } else {
                    Write-AgentLog 'WARN' "Ack returned HTTP $($ackResp.StatusCode); skipping action $action"
                }
            } catch {
                Write-AgentLog 'WARN' "Ack failed for command $cmdId; skipping action: $($_.Exception.Message)"
            }
        } else {
            Write-AgentLog 'WARN' "Unexpected poll response"
        }
    } catch {
        Write-AgentLog 'WARN' "Poll failed: $($_.Exception.Message); retrying in ${BackoffSec}s"
        Start-Sleep -Seconds $BackoffSec
        $BackoffSec = [Math]::Min($BackoffSec * 2, $MaxBackoffSec)
    }
}
