# Правило брандмауэра, которое MSI создаёт при «Принимать подключения из сети» (CG_BINDANY=1)
$FirewallRuleName = "CodeGuard License Server"

function Get-CgFirewallRules { return @(Get-NetFirewallRule -DisplayName $FirewallRuleName -ErrorAction SilentlyContinue) }

function Remove-CgFirewallRules { Get-CgFirewallRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue }

# Проверяет содержимое правила: входящее, разрешить, TCP-порт, только exe и служба, профили, удалённые адреса
function Test-CgFirewallRule([int]$port, [string]$program, [string]$service, [string]$remote) {
    $rules = @(Get-CgFirewallRules)
    Check "firewall rule created (network access on)" ($rules.Count -eq 1) "count=$($rules.Count)"
    if ($rules.Count -lt 1) { return }
    $rule = $rules[0]
    $ports = $rule | Get-NetFirewallPortFilter
    $app = $rule | Get-NetFirewallApplicationFilter
    $svc = $rule | Get-NetFirewallServiceFilter
    $addr = $rule | Get-NetFirewallAddressFilter
    Check "rule: enabled, inbound, allow, TCP $port" ("$($rule.Enabled)" -eq "True" -and "$($rule.Direction)" -eq "Inbound" -and "$($rule.Action)" -eq "Allow" -and
        "$($ports.Protocol)" -eq "TCP" -and "$($ports.LocalPort)" -eq "$port") "$($rule.Direction) $($rule.Action) $($ports.Protocol) $($ports.LocalPort)"
    Check "rule: only the server exe and its service" ($app.Program -ieq $program -and $svc.Service -ieq $service) "program=$($app.Program) service=$($svc.Service)"
    Check "rule: Domain and Private profiles, not Public" ("$($rule.Profile)" -eq "Domain, Private") "profile=$($rule.Profile)"
    Check "rule: remote addresses from CG_FWREMOTE" (@($addr.RemoteAddress) -contains $remote) "remote=$(@($addr.RemoteAddress) -join ',')"
}
