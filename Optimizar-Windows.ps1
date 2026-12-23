<#
.SYNOPSIS
  Optimizador de Windows 10 y 11: bloatware, servicios, privacidad, limpieza, disco y mas.
  Detecta solo la version de Windows y el tipo de equipo. Guarda los valores originales
  para poder DESHACER los cambios (opcion R del menu). NO desactiva Defender, Firewall,
  UAC, SmartScreen ni Windows Update.

  Sin parametros muestra un menu. Parametros opcionales (para uso sin menu):

.PARAMETER Simular
  Muestra lo que haria, sin cambiar nada.
.PARAMETER Optimizar
  Cambios recomendados (apps, servicios, tareas de telemetria, privacidad, limpieza).
.PARAMETER QuitarXbox
  Elimina las apps de Xbox.
.PARAMETER DesactivarHibernacion
  Apaga la hibernacion (libera varios GB, pero desactiva el "inicio rapido").
.PARAMETER DesactivarIndexacion
  Desactiva la indexacion de busqueda (util en discos mecanicos).
.PARAMETER MaxRendimiento
  Plan de energia Maximo rendimiento (mas consumo y calor).
.PARAMETER ReducirDefender
  Baja el uso de CPU de Windows Defender en los analisis (la proteccion sigue activa).
.PARAMETER PoliticaActualizaciones
  Politica de actualizaciones estilo "Security (Recommended)" de Chris Titus.
.PARAMETER GestorInicio
  Lista los programas de inicio y deja activar/desactivar los que elijas.
.PARAMETER OptimizarDisco
  Revisa la salud del disco y hace TRIM (SSD) o desfragmenta (HDD).
.PARAMETER LimpiezaProfunda
  Cache de navegadores, miniaturas y volcados de memoria.
.PARAMETER Mantenimiento
  Repara archivos del sistema (DISM + SFC). Lento.
.PARAMETER SeguridadExtra
  Bloqueo de apps no deseadas en Defender, SMBv1 y Autorun apagados, asistencia remota off.
.PARAMETER AhorroRam
  Ahorro extra de RAM: navegadores sin segundo plano y busqueda del Inicio sin Bing.
.PARAMETER DesactivarOneDrive
  Desactiva OneDrive (solo si no lo usas).
.PARAMETER Informe
  Muestra RAM, procesos, arranque y espacio, comparado con la primera optimizacion.
.PARAMETER Restaurar
  Deshace los cambios guardados por el script.
.PARAMETER Auditar
  Auditoria de seguridad (solo lectura): firewall, Defender, cuentas, red, persistencia, etc.
.PARAMETER CorregirSeguridad
  Audita y aplica las correcciones marcadas como seguras (se pueden deshacer con -Restaurar).
.PARAMETER InstalarWinget
  Instala/registra winget (Instalador de aplicacion de Microsoft) si falta.
.PARAMETER InstalarApps
  Lista de IDs de winget separados por coma (por ejemplo: Google.Chrome,Discord.Discord).
.PARAMETER ActualizarApps
  Actualiza todas las aplicaciones con winget.
.PARAMETER CorregirIds
  Aplica correcciones de seguridad por ID (usa -HallazgosJson con el resultado de una auditoria).
.PARAMETER AuditarJson
  Guarda el resultado de la auditoria en este archivo JSON (lo usa la ventana grafica).
.PARAMETER SinPreguntas
  No hace preguntas: usa la respuesta segura por defecto (lo usa la ventana grafica).
.PARAMETER ConfirmarOneDrive
  Confirma de antemano que OneDrive puede desactivarse aunque tenga una cuenta iniciada.
.PARAMETER Texto
  Usa el menu de texto en lugar de la ventana grafica.
.PARAMETER ExportarApps
  Guarda en este archivo JSON la lista de aplicaciones instaladas (winget export).
.PARAMETER ImportarApps
  Instala las aplicaciones de un archivo JSON creado con -ExportarApps (winget import).
.PARAMETER DnsProveedor
  Cambia el DNS de las conexiones activas a un DNS privado gratuito que bloquea anuncios y rastreadores: adguard o controld.
.PARAMETER DnsCifrado
  Con -DnsProveedor: usa DNS cifrado (DoH) si tu Windows lo soporta (Windows 11).
.PARAMETER DnsAutomatico
  Vuelve el DNS de las conexiones activas a automatico (DHCP).
.PARAMETER ProbarDns
  Prueba si el proveedor indicado (adguard o controld) bloquea dominios de publicidad.
.PARAMETER Reparar
  Repara algo comun: red, winupdate, tienda, iconos, explorador, spooler, reloj. Informes de solo lectura: dispositivos, espacio.
.PARAMETER RestaurarIds
  Deshace solo algunos cambios guardados (lista tipo registro:0,servicios:1; la arma la ventana en Historial de cambios).
.PARAMETER RespaldoDestino
  Carpeta donde copiar el respaldo antes de formatear (usa -RespaldoItems).
.PARAMETER RespaldoItems
  Que copiar: documentos,escritorio,imagenes,videos,musica,descargas,favoritos,wifi,licencia,programas.
.PARAMETER RespaldoTamanos
  Solo calcula cuanto ocupa lo elegido en -RespaldoItems.
.PARAMETER OmitirPuntoRestauracion
  SOLO PARA PRUEBAS AUTOMATICAS: no crea el punto de restauracion (en uso normal conviene dejarlo).
.PARAMETER CapturarPantallas
  Modo de prueba: abre la ventana, guarda una imagen de cada pagina en esta carpeta y se cierra sola.
.PARAMETER CapturarJson
  Con -CapturarPantallas: resultado de una auditoria (JSON) para mostrar la pagina Seguridad con datos.
.PARAMETER SinDpi
  No activa la escala para pantallas de alta resolucion (por si la ventana se ve desacomodada).
.PARAMETER GuardarRegistro
  Ruta de un archivo donde guardar el registro de la sesion al terminar.
  Sin este parametro el script NO crea archivos automaticamente: al cerrar te pregunta si queres guardar un registro.
.PARAMETER SinMenu
  No muestra el menu.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Optimizar-Windows.ps1
  powershell -ExecutionPolicy Bypass -File .\Optimizar-Windows.ps1 -Simular
  powershell -ExecutionPolicy Bypass -File .\Optimizar-Windows.ps1 -Optimizar -MaxRendimiento
#>
param(
    [switch]$Simular,
    [switch]$Optimizar,
    [switch]$QuitarXbox,
    [switch]$DesactivarHibernacion,
    [switch]$DesactivarIndexacion,
    [switch]$MaxRendimiento,
    [switch]$ReducirDefender,
    [switch]$PoliticaActualizaciones,
    [switch]$GestorInicio,
    [switch]$OptimizarDisco,
    [switch]$LimpiezaProfunda,
    [switch]$Mantenimiento,
    [switch]$SeguridadExtra,
    [switch]$AhorroRam,
    [switch]$DesactivarOneDrive,
    [switch]$Informe,
    [switch]$Restaurar,
    [switch]$Auditar,
    [switch]$CorregirSeguridad,
    [switch]$InstalarWinget,
    [switch]$ActualizarApps,
    [string]$InstalarApps,
    [string]$CorregirIds,
    [string]$AuditarJson,
    [string]$HallazgosJson,
    [switch]$SinPreguntas,
    [switch]$ConfirmarOneDrive,
    [switch]$Texto,
    [string]$ExportarApps,
    [string]$ImportarApps,
    [string]$DnsProveedor,
    [switch]$DnsCifrado,
    [switch]$DnsAutomatico,
    [string]$ProbarDns,
    [string]$Reparar,
    [switch]$OmitirPuntoRestauracion,
    [string]$CapturarPantallas,
    [string]$CapturarJson,
    [string]$RestaurarIds,
    [string]$RespaldoDestino,
    [string]$RespaldoItems,
    [switch]$RespaldoTamanos,
    [switch]$SinDpi,
    [string]$GuardarRegistro,
    [switch]$SinMenu
)

# ---------- Compatibilidad: necesita Windows PowerShell 5.1 ----------
# En PowerShell 7+ faltan cmdlets (Checkpoint-Computer, DISM) y la eliminacion de apps falla.
# Direccion del gist (sin hash: siempre la ultima version). Solo cambiala si cambias de gist:
$UrlScript = 'https://gist.githubusercontent.com/N1mZ0r/fdf19ea042302113f937c1dee9f07c56/raw/Optimizar-Windows.ps1'
$ScriptVersion = '2.3.6'
if ($PSVersionTable.PSEdition -eq 'Core') {
    Write-Host "Detecte PowerShell 7. Reabriendo el script en Windows PowerShell 5.1..." -ForegroundColor Yellow
    $extra = @(); $extraCmd = @()
    foreach ($k in $PSBoundParameters.Keys) {
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { if ($v.IsPresent) { $extra += "-$k"; $extraCmd += "-$k" } }
        elseif ($null -ne $v -and "$v" -ne '') { $extra += "-$k"; $extra += "$v"; $extraCmd += "-$k '$v'" }
    }
    $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if ($PSCommandPath) {
        & $ps51 -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath @extra
    } else {
        # Se guarda una copia local y se ejecuta con -File: la linea "irm + scriptblock" la marcan los antivirus como sospechosa
        $copia = $null
        try {
            $dirc = Join-Path $env:ProgramData 'OptimizadorWindows'
            New-Item -ItemType Directory -Path $dirc -Force | Out-Null
            $copia = Join-Path $dirc ('Optimizar-Windows_copia_{0}.ps1' -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
            $textoCopia = [string](Invoke-RestMethod -Uri $UrlScript -ErrorAction Stop)
            if ($textoCopia -notmatch 'ScriptVersion') { throw 'descarga invalida' }
            [System.IO.File]::WriteAllText($copia, $textoCopia, (New-Object System.Text.UTF8Encoding($true)))
        } catch { $copia = $null }
        if ($copia) {
            & $ps51 -NoProfile -ExecutionPolicy Bypass -File $copia @extra
            Remove-Item -LiteralPath $copia -Force -ErrorAction SilentlyContinue
        } else {
            $cmd = "& ([scriptblock]::Create((irm '$UrlScript'))) " + ($extraCmd -join ' ')
            & $ps51 -NoProfile -ExecutionPolicy Bypass -Command $cmd
        }
    }
    return
}

$ErrorActionPreference = 'Stop'

# ---------- Estado compartido ----------
$Cuenta = @{ ok = 0; error = 0; aviso = 0; punto = $false }
$unidad = $env:SystemDrive.TrimEnd(':')
$DirEstado = Join-Path $env:ProgramData 'OptimizadorWindows'
$ArchivoEstado = Join-Path $DirEstado 'estado.json'
$SesionId = [guid]::NewGuid().ToString('N').Substring(0, 8)
$RutaSesionTemp = Join-Path $env:TEMP "optimizador_sesion_$SesionId.txt"
$RutaInformeTemp = Join-Path $env:TEMP "optimizador_informe_$SesionId.txt"
$Estado = @{
    registro    = New-Object System.Collections.ArrayList
    servicios   = New-Object System.Collections.ArrayList
    tareas      = New-Object System.Collections.ArrayList
    firewall    = New-Object System.Collections.ArrayList
    caracteristicas = New-Object System.Collections.ArrayList
    dns         = New-Object System.Collections.ArrayList
    dohServidores = New-Object System.Collections.ArrayList
    energia     = $null
    defender    = $null
    hibernacion = $null
    base        = $null
}

# ---------- Utilidades ----------
function Titulo($t) { Write-Host ""; Write-Host "=== $t ===" -ForegroundColor Cyan }

function Hacer([string]$desc, [scriptblock]$accion) {
    if ($Simular) { Write-Host "  [simulado] $desc" -ForegroundColor DarkGray; return }
    try   { & $accion; $Cuenta.ok++; Write-Host "  [ok] $desc" -ForegroundColor Green }
    catch { $Cuenta.error++; Write-Host "  [error] $desc -> $($_.Exception.Message)" -ForegroundColor Red }
}

function Prop($objeto, $nombre) { if ($objeto) { return $objeto.$nombre } else { return $null } }

# ---------- Estado guardado (para poder deshacer) ----------
function Cargar-Estado {
    if (-not (Test-Path $ArchivoEstado)) { return }
    try {
        $j = Get-Content -Path $ArchivoEstado -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($k in 'registro', 'servicios', 'tareas', 'firewall', 'caracteristicas', 'dns', 'dohServidores') {
            if ($j.$k) { foreach ($x in @($j.$k)) { [void]$Estado[$k].Add($x) } }
        }
        foreach ($k in 'energia', 'defender', 'hibernacion', 'base') {
            if ($null -ne $j.$k) { $Estado[$k] = $j.$k }
        }
    } catch {
        Write-Host "  [aviso] No se pudo leer el estado guardado: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function Guardar-Estado {
    if ($Simular) { return }
    try {
        if (-not (Test-Path $DirEstado)) { New-Item -ItemType Directory -Path $DirEstado -Force | Out-Null }
        $Estado | ConvertTo-Json -Depth 6 | Set-Content -Path $ArchivoEstado -Encoding UTF8
    } catch {
        Write-Host "  [aviso] No se pudo guardar el estado (no se podra deshacer): $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# Guarda el valor ORIGINAL de un valor de registro (solo la primera vez que se toca)
function Guardar-Registro($ruta, $nombre) {
    foreach ($e in $Estado.registro) { if ($e.Ruta -eq $ruta -and $e.Nombre -eq $nombre) { return } }
    $existia = $false; $tipo = $null; $valor = $null
    try {
        $clave = Get-Item -Path $ruta -ErrorAction Stop
        $v = $clave.GetValue($nombre, $null, 'DoNotExpandEnvironmentNames')
        if ($null -ne $v) {
            $existia = $true
            $tipo = $clave.GetValueKind($nombre).ToString()
            if ($v -is [byte[]]) { $valor = [Convert]::ToBase64String($v) } else { $valor = $v }
        }
    } catch {}
    [void]$Estado.registro.Add([pscustomobject]@{ Ruta = $ruta; Nombre = $nombre; Existia = $existia; Tipo = $tipo; Valor = $valor })
}

function Set-Reg($ruta, $nombre, $valor, $tipo = 'DWord') {
    Guardar-Registro $ruta $nombre
    if (-not (Test-Path $ruta)) { New-Item -Path $ruta -Force | Out-Null }
    Set-ItemProperty -Path $ruta -Name $nombre -Value $valor -Type $tipo
}

function Guardar-Servicio($nombre) {
    foreach ($e in $Estado.servicios) { if ($e.Nombre -eq $nombre) { return } }
    try {
        $k = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$nombre" -ErrorAction Stop
        $retrasado = 0
        if ($k.DelayedAutostart -eq 1) { $retrasado = 1 }
        [void]$Estado.servicios.Add([pscustomobject]@{ Nombre = $nombre; Inicio = [int]$k.Start; Retrasado = $retrasado })
    } catch {}
}

function Cambiar-Servicio($nombre, $tipo) {
    Guardar-Servicio $nombre
    if ($tipo -eq 'Disabled') { Stop-Service -Name $nombre -Force -ErrorAction SilentlyContinue }
    Set-Service -Name $nombre -StartupType $tipo
}

function Guardar-Tarea($ruta, $nombre, $habilitada) {
    foreach ($e in $Estado.tareas) { if ($e.Ruta -eq $ruta -and $e.Nombre -eq $nombre) { return } }
    [void]$Estado.tareas.Add([pscustomobject]@{ Ruta = $ruta; Nombre = $nombre; Habilitada = [bool]$habilitada })
}

function Guardar-Energia {
    if ($Estado.energia) { return }
    $salida = (& powercfg.exe /getactivescheme) -join ' '
    if ($salida -match '([0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})') { $Estado.energia = $Matches[1] }
}

function Guardar-Defender {
    if ($Estado.defender) { return }
    $mp = Get-MpPreference
    $Estado.defender = [pscustomobject]@{
        ScanAvgCPULoadFactor  = [int]$mp.ScanAvgCPULoadFactor
        EnableLowCpuPriority  = [bool]$mp.EnableLowCpuPriority
        ScanOnlyIfIdleEnabled = [bool]$mp.ScanOnlyIfIdleEnabled
        PUAProtection         = [int]$mp.PUAProtection
    }
}

function Guardar-Hibernacion {
    if ($null -ne $Estado.hibernacion) { return }
    try {
        $h = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -Name HibernateEnabled -ErrorAction Stop).HibernateEnabled
        $Estado.hibernacion = ($h -eq 1)
    } catch {}
}

function Elegido($sel, [string]$cat, [int]$i) {
    if ($null -eq $sel) { return $true }
    return (@($sel) -contains ('{0}:{1}' -f $cat, $i))
}

# Lista legible de lo guardado para deshacer (la usa la ventana en Historial de cambios)
function Texto-Historial {
    $l = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $Estado.registro.Count; $i++) {
        $e = $Estado.registro[$i]
        if ($e.Existia) { if ($e.Tipo -eq 'Binary') { $orig = '(binario)' } else { $orig = [string]$e.Valor } } else { $orig = 'no existia (se borra)' }
        [void]$l.Add([pscustomobject]@{ Clave = "registro:$i"; Tipo = 'Registro'; Texto = ("{0}  en {1}  | original: {2}" -f $e.Nombre, ([string]$e.Ruta -replace '^HKLM:\\SOFTWARE\\', 'HKLM\...\' -replace '^HKCU:\\Software\\', 'HKCU\...\'), $orig) })
    }
    for ($i = 0; $i -lt $Estado.servicios.Count; $i++) {
        $e = $Estado.servicios[$i]
        $m = 'Manual'; if ([int]$e.Inicio -eq 2) { $m = 'Automatico' } elseif ([int]$e.Inicio -eq 4) { $m = 'Desactivado' }
        [void]$l.Add([pscustomobject]@{ Clave = "servicios:$i"; Tipo = 'Servicio'; Texto = ("{0}  | inicio original: {1}" -f $e.Nombre, $m) })
    }
    for ($i = 0; $i -lt $Estado.tareas.Count; $i++) {
        $e = $Estado.tareas[$i]
        if ($e.Habilitada) { $x = 'estaba habilitada: se vuelve a habilitar' } else { $x = 'ya estaba desactivada: no se toca' }
        [void]$l.Add([pscustomobject]@{ Clave = "tareas:$i"; Tipo = 'Tarea programada'; Texto = ("{0}  | {1}" -f $e.Nombre, $x) })
    }
    for ($i = 0; $i -lt $Estado.firewall.Count; $i++) {
        $e = $Estado.firewall[$i]
        [void]$l.Add([pscustomobject]@{ Clave = "firewall:$i"; Tipo = 'Firewall'; Texto = ("Perfil {0}  | original: activado={1}, entrantes={2}" -f $e.Nombre, $e.Enabled, $e.DefaultInboundAction) })
    }
    for ($i = 0; $i -lt $Estado.caracteristicas.Count; $i++) {
        [void]$l.Add([pscustomobject]@{ Clave = "caracteristicas:$i"; Tipo = 'Caracteristica de Windows'; Texto = ("{0}  | se vuelve a activar" -f $Estado.caracteristicas[$i]) })
    }
    for ($i = 0; $i -lt $Estado.dns.Count; $i++) {
        $e = $Estado.dns[$i]
        if ($e.Automatico) { $o = 'automatico' } else { $o = (@($e.V4) -join ', ') }
        [void]$l.Add([pscustomobject]@{ Clave = "dns:$i"; Tipo = 'DNS'; Texto = ("Conexion {0}  | original: {1}" -f $e.Nombre, $o) })
    }
    for ($i = 0; $i -lt $Estado.dohServidores.Count; $i++) {
        [void]$l.Add([pscustomobject]@{ Clave = "dohServidores:$i"; Tipo = 'DNS cifrado'; Texto = ("Se quita el DNS cifrado agregado para {0}" -f $Estado.dohServidores[$i]) })
    }
    if ($Estado.energia) { [void]$l.Add([pscustomobject]@{ Clave = 'energia:0'; Tipo = 'Energia'; Texto = ("Plan de energia original: {0}" -f $Estado.energia) }) }
    if ($Estado.defender) { [void]$l.Add([pscustomobject]@{ Clave = 'defender:0'; Tipo = 'Defender'; Texto = 'Valores originales de CPU de analisis y proteccion contra apps no deseadas' }) }
    if ($Estado.hibernacion -eq $true) { [void]$l.Add([pscustomobject]@{ Clave = 'hibernacion:0'; Tipo = 'Hibernacion'; Texto = 'Se vuelve a activar la hibernacion' }) }
    return @($l)
}

# $sel = $null: deshace todo. $sel = lista tipo 'registro:0': deshace solo eso y deja el resto guardado.
function Restaurar-Cambios($sel = $null) {
    Titulo "Restaurar cambios del script"
    $hay = ($Estado.registro.Count -gt 0) -or ($Estado.servicios.Count -gt 0) -or ($Estado.tareas.Count -gt 0) -or
           $Estado.energia -or $Estado.defender -or ($null -ne $Estado.hibernacion) -or
           ($Estado.firewall.Count -gt 0) -or ($Estado.caracteristicas.Count -gt 0) -or ($Estado.dns.Count -gt 0) -or ($Estado.dohServidores.Count -gt 0)
    if (-not $hay) { Write-Host "  No hay cambios guardados para deshacer."; return }

    for ($i = 0; $i -lt $Estado.registro.Count; $i++) {
        if (-not (Elegido $sel 'registro' $i)) { continue }
        $e = $Estado.registro[$i]
        Hacer "Registro: $($e.Nombre)" {
            if ($e.Existia) {
                $valor = $e.Valor
                if ($e.Tipo -eq 'Binary') { $valor = [Convert]::FromBase64String([string]$e.Valor) }
                if (-not (Test-Path $e.Ruta)) { New-Item -Path $e.Ruta -Force | Out-Null }
                Set-ItemProperty -Path $e.Ruta -Name $e.Nombre -Value $valor -Type $e.Tipo
            } else {
                Remove-ItemProperty -Path $e.Ruta -Name $e.Nombre -ErrorAction SilentlyContinue
            }
        }
    }
    for ($i = 0; $i -lt $Estado.servicios.Count; $i++) {
        if (-not (Elegido $sel 'servicios' $i)) { continue }
        $s = $Estado.servicios[$i]
        Hacer "Servicio: $($s.Nombre)" {
            $modo = 'demand'
            switch ([int]$s.Inicio) {
                2 { if ([int]$s.Retrasado -eq 1) { $modo = 'delayed-auto' } else { $modo = 'auto' } }
                3 { $modo = 'demand' }
                4 { $modo = 'disabled' }
            }
            & sc.exe config $s.Nombre start= $modo | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "sc.exe devolvio $LASTEXITCODE" }
        }
    }
    for ($i = 0; $i -lt $Estado.tareas.Count; $i++) {
        if (-not (Elegido $sel 'tareas' $i)) { continue }
        $t = $Estado.tareas[$i]
        if ($t.Habilitada) {
            Hacer "Tarea programada: $($t.Nombre)" { Enable-ScheduledTask -TaskPath $t.Ruta -TaskName $t.Nombre | Out-Null }
        }
    }
    if ($Estado.energia -and (Elegido $sel 'energia' 0)) {
        Hacer "Plan de energia original" { & powercfg.exe /setactive $Estado.energia; if ($LASTEXITCODE -ne 0) { throw "powercfg codigo $LASTEXITCODE" } }
    }
    if ($Estado.defender -and (Elegido $sel 'defender' 0)) {
        Hacer "Defender: valores originales de CPU" {
            $d = $Estado.defender
            Set-MpPreference -ScanAvgCPULoadFactor ([int]$d.ScanAvgCPULoadFactor) -EnableLowCpuPriority ([bool]$d.EnableLowCpuPriority) -ScanOnlyIfIdleEnabled ([bool]$d.ScanOnlyIfIdleEnabled)
        }
        Hacer "Defender: proteccion contra apps no deseadas (valor original)" { Set-MpPreference -PUAProtection ([int]$Estado.defender.PUAProtection) }
    }
    for ($i = 0; $i -lt $Estado.firewall.Count; $i++) {
        if (-not (Elegido $sel 'firewall' $i)) { continue }
        $f = $Estado.firewall[$i]
        Hacer "Firewall (perfil $($f.Nombre)): valores originales" { Set-NetFirewallProfile -Name $f.Nombre -Enabled $f.Enabled -DefaultInboundAction $f.DefaultInboundAction }
    }
    for ($i = 0; $i -lt $Estado.caracteristicas.Count; $i++) {
        if (-not (Elegido $sel 'caracteristicas' $i)) { continue }
        $c = $Estado.caracteristicas[$i]
        Hacer "Caracteristica de Windows reactivada: $c" { Enable-WindowsOptionalFeature -Online -FeatureName $c -NoRestart -All | Out-Null }
    }
    $tocoDns = $false
    for ($i = 0; $i -lt $Estado.dns.Count; $i++) {
        if (-not (Elegido $sel 'dns' $i)) { continue }
        $d = $Estado.dns[$i]; $tocoDns = $true
        Hacer "DNS de '$($d.Nombre)': valores originales" {
            if ($d.Automatico) { Set-DnsClientServerAddress -InterfaceAlias $d.Nombre -ResetServerAddresses }
            else {
                if (@($d.V4).Count -gt 0) { Set-DnsClientServerAddress -InterfaceAlias $d.Nombre -ServerAddresses @($d.V4) }
                if (@($d.V6).Count -gt 0) { try { Set-DnsClientServerAddress -InterfaceAlias $d.Nombre -ServerAddresses @($d.V6) } catch {} }
            }
        }
    }
    for ($i = 0; $i -lt $Estado.dohServidores.Count; $i++) {
        if (-not (Elegido $sel 'dohServidores' $i)) { continue }
        $ip = $Estado.dohServidores[$i]; $tocoDns = $true
        Hacer "DNS cifrado: quitar $ip" { Remove-DnsClientDohServerAddress -ServerAddress $ip }
    }
    if ($tocoDns) { Hacer "Vaciar la cache DNS" { Clear-DnsClientCache } }
    if ($Estado.hibernacion -eq $true -and (Elegido $sel 'hibernacion' 0)) {
        Hacer "Hibernacion reactivada" { & powercfg.exe /hibernate on }
    }

    if (-not $Simular) {
        if ($null -eq $sel) {
            $Estado.registro.Clear(); $Estado.servicios.Clear(); $Estado.tareas.Clear(); $Estado.firewall.Clear(); $Estado.caracteristicas.Clear(); $Estado.dns.Clear(); $Estado.dohServidores.Clear()
            $Estado.energia = $null; $Estado.defender = $null; $Estado.hibernacion = $null
            if (Test-Path $ArchivoEstado) { Remove-Item -Path $ArchivoEstado -Force -ErrorAction SilentlyContinue }
        } else {
            # se quita de la lista solo lo que se restauro (de atras hacia adelante); el resto queda guardado
            foreach ($cat in 'registro', 'servicios', 'tareas', 'firewall', 'caracteristicas', 'dns', 'dohServidores') {
                for ($i = $Estado[$cat].Count - 1; $i -ge 0; $i--) { if (Elegido $sel $cat $i) { $Estado[$cat].RemoveAt($i) } }
            }
            if (Elegido $sel 'energia' 0) { $Estado.energia = $null }
            if (Elegido $sel 'defender' 0) { $Estado.defender = $null }
            if (Elegido $sel 'hibernacion' 0) { $Estado.hibernacion = $null }
            Guardar-Estado
        }
        Write-Host "  Listo. Las apps eliminadas no se restauran con esto: reinstalalas desde Microsoft Store" -ForegroundColor Yellow
        Write-Host "  o usa el punto de restauracion de Windows. Reinicia la PC para terminar." -ForegroundColor Yellow
    }
}

# ---------- Deteccion del equipo ----------
function Obtener-Equipo {
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $version = $cv.DisplayVersion
    if (-not $version) { $version = $cv.ReleaseId }
    $cpu = 'Procesador desconocido'
    try { $cpu = ((Get-CimInstance Win32_Processor | Select-Object -First 1).Name -replace '\s+', ' ').Trim() } catch {}
    $ram = 0
    try { $ram = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1) } catch {}
    $disco = 'Desconocido'
    try {
        $nro = (Get-Partition -DriveLetter $unidad | Get-Disk).Number
        $tipoDisco = (Get-PhysicalDisk | Where-Object { $_.DeviceId -eq "$nro" } | Select-Object -First 1).MediaType
        if ($tipoDisco -eq 'SSD' -or $tipoDisco -eq 'HDD') { $disco = [string]$tipoDisco }
    } catch {}
    $portatil = $false
    try { if (Get-CimInstance Win32_Battery -ErrorAction Stop) { $portatil = $true } } catch {}
    if (-not $portatil) {
        try {
            $chasis = @((Get-CimInstance Win32_SystemEnclosure).ChassisTypes)
            foreach ($c in $chasis) { if (@(8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32) -contains [int]$c) { $portatil = $true } }
        } catch {}
    }
    [pscustomobject]@{ Version = $version; CPU = $cpu; RamGB = $ram; Disco = $disco; Portatil = $portatil }
}

# ---------- Programas de inicio ----------
function Inicio-Desactivado($clave, $nombre) {
    try {
        $b = (Get-Item -Path $clave -ErrorAction Stop).GetValue($nombre)
        if (($b -is [byte[]]) -and $b.Length -gt 0) { return (($b[0] % 2) -eq 1) }
    } catch {}
    return $false
}

function Obtener-Inicio {
    $lista = New-Object System.Collections.ArrayList
    $ap = 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
    $fuentes = @(
        @{ Clave = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Aprob = "HKCU:\$ap\Run"; Origen = 'Usuario' },
        @{ Clave = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Aprob = "HKLM:\$ap\Run"; Origen = 'Equipo' },
        @{ Clave = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Aprob = "HKLM:\$ap\Run32"; Origen = 'Equipo 32 bits' }
    )
    foreach ($f in $fuentes) {
        if (-not (Test-Path $f.Clave)) { continue }
        $k = Get-Item -Path $f.Clave
        foreach ($nom in $k.GetValueNames()) {
            if (-not $nom) { continue }
            [void]$lista.Add([pscustomobject]@{
                Nombre = $nom; Comando = [string]$k.GetValue($nom); Origen = $f.Origen
                Aprob = $f.Aprob; Desactivado = (Inicio-Desactivado $f.Aprob $nom) })
        }
    }
    $carpetas = @(
        @{ Ruta = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"; Aprob = "HKCU:\$ap\StartupFolder"; Origen = 'Carpeta Inicio (usuario)' },
        @{ Ruta = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"; Aprob = "HKLM:\$ap\StartupFolder"; Origen = 'Carpeta Inicio (equipo)' }
    )
    foreach ($c in $carpetas) {
        if (-not (Test-Path $c.Ruta)) { continue }
        foreach ($a in @(Get-ChildItem -Path $c.Ruta -File -Force | Where-Object { $_.Name -ne 'desktop.ini' })) {
            [void]$lista.Add([pscustomobject]@{
                Nombre = $a.Name; Comando = $a.FullName; Origen = $c.Origen
                Aprob = $c.Aprob; Desactivado = (Inicio-Desactivado $c.Aprob $a.Name) })
        }
    }
    return $lista
}

function Cambiar-Inicio($item, $desactivar) {
    $bytes = New-Object 'byte[]' 12
    if ($desactivar) { $bytes[0] = 3 } else { $bytes[0] = 2 }
    Set-Reg $item.Aprob $item.Nombre $bytes 'Binary'
}

function Gestor-Inicio {
    Titulo "Programas de inicio"
    while ($true) {
        $lista = @(Obtener-Inicio)
        if ($lista.Count -eq 0) { Write-Host "  No hay programas de inicio en el registro ni en las carpetas de Inicio."; return }
        Write-Host ""
        for ($i = 0; $i -lt $lista.Count; $i++) {
            $it = $lista[$i]
            if ($it.Desactivado) { $est = 'DESACTIVADO'; $col = 'DarkGray' } else { $est = 'activo     '; $col = 'White' }
            $cmd = $it.Comando
            if ($cmd.Length -gt 62) { $cmd = $cmd.Substring(0, 59) + '...' }
            Write-Host ("  {0,2}. [{1}] {2}  ({3})" -f ($i + 1), $est, $it.Nombre, $it.Origen) -ForegroundColor $col
            Write-Host ("        {0}" -f $cmd) -ForegroundColor DarkGray
        }
        Write-Host ""
        Write-Host "  Escribi los numeros a activar/desactivar (ej: 2 5). Enter = terminar."
        Write-Host "  Desactivar no desinstala nada: podes volver a activarlo cuando quieras." -ForegroundColor DarkGray
        $r = ([string](Read-Host "Numeros")).Trim()
        if (-not $r) { return }
        foreach ($t in ($r -split '[\s,]+')) {
            $idx = 0
            if (-not [int]::TryParse($t, [ref]$idx)) { continue }
            if ($idx -lt 1 -or $idx -gt $lista.Count) { continue }
            $it = $lista[$idx - 1]
            if ($it.Nombre -match 'SecurityHealth|Windows Defender|WindowsDefender') {
                Write-Host "  [protegido] $($it.Nombre) no se modifica (es de seguridad)" -ForegroundColor Yellow
                continue
            }
            $desact = -not $it.Desactivado
            if ($desact) { $accion = 'Desactivar' } else { $accion = 'Activar' }
            Hacer "$accion inicio: $($it.Nombre)" { Cambiar-Inicio $it $desact }
        }
        if ($Simular) { return }
    }
}

# ---------- Mediciones (antes / despues) ----------
function Medir {
    $so = Get-CimInstance Win32_OperatingSystem
    $total = [math]::Round($so.TotalVisibleMemorySize / 1MB, 1)
    $libre = [math]::Round($so.FreePhysicalMemory / 1MB, 1)
    $arranque = $null
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 100 } -MaxEvents 1 -ErrorAction Stop
        $xml = [xml]$ev.ToXml()
        $ms = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'BootTime' }).'#text'
        if ($ms) { $arranque = [math]::Round([double]$ms / 1000, 0) }
    } catch {}
    $activos = 0
    try { $activos = @(Obtener-Inicio | Where-Object { -not $_.Desactivado }).Count } catch {}
    [pscustomobject]@{
        Fecha       = (Get-Date -Format 'yyyy-MM-dd HH:mm')
        RamUsadaGB  = [math]::Round($total - $libre, 1)
        RamTotalGB  = $total
        Procesos    = @(Get-Process).Count
        ArranqueSeg = $arranque
        LibreGB     = [math]::Round((Get-PSDrive -Name $unidad).Free / 1GB, 1)
        Inicio      = $activos
    }
}

function Linea-Informe($etiqueta, $ahora, $antes, $unidadTxt) {
    if ($null -eq $ahora) { $a = 'n/d' } else { $a = "$ahora $unidadTxt" }
    $txt = "  {0,-28}: {1}" -f $etiqueta, $a
    if ($null -ne $antes -and $null -ne $ahora) { $txt += "   (antes: $antes $unidadTxt)" }
    Write-Host $txt
}

function Mostrar-TopRam {
    Write-Host ""
    Write-Host "  Procesos que mas RAM usan (agrupados por nombre; es aproximado porque la memoria compartida se cuenta en cada proceso):" -ForegroundColor DarkGray
    Get-Process | Group-Object Name | ForEach-Object {
        [pscustomobject]@{ Nombre = $_.Name; Cant = $_.Count; MB = [int](($_.Group | Measure-Object WorkingSet64 -Sum).Sum / 1MB) }
    } | Sort-Object MB -Descending | Select-Object -First 12 | ForEach-Object {
        Write-Host ("   {0,-30} x{1,-3} {2,6} MB" -f $_.Nombre, $_.Cant, $_.MB)
    }
}

function Mostrar-Comparacion($act, $ref, $nombreRef) {
    if ($ref) { Write-Host "  Comparado con: $nombreRef ($($ref.Fecha))" -ForegroundColor DarkGray }
    Linea-Informe 'RAM en uso' $act.RamUsadaGB (Prop $ref 'RamUsadaGB') 'GB'
    Linea-Informe 'Procesos' $act.Procesos (Prop $ref 'Procesos') ''
    Linea-Informe 'Programas de inicio activos' $act.Inicio (Prop $ref 'Inicio') ''
    Linea-Informe 'Espacio libre en disco' $act.LibreGB (Prop $ref 'LibreGB') 'GB'
    Linea-Informe 'Ultimo arranque de Windows' $act.ArranqueSeg (Prop $ref 'ArranqueSeg') 's'
}

# ---------- Listas de apps ----------
$appsBase = @(
    'Microsoft.3DBuilder', 'Microsoft.Microsoft3DViewer', 'Microsoft.Print3D', 'Microsoft.MixedReality.Portal',
    'Microsoft.BingNews', 'Microsoft.BingWeather', 'Microsoft.BingFinance', 'Microsoft.BingSports', 'Microsoft.BingTravel',
    'Microsoft.GetHelp', 'Microsoft.Getstarted', 'Microsoft.Messaging', 'Microsoft.OneConnect', 'Microsoft.People',
    'Microsoft.SkypeApp', 'Microsoft.WindowsFeedbackHub', 'Microsoft.MicrosoftOfficeHub',
    'Microsoft.MicrosoftSolitaireCollection', 'Microsoft.ZuneMusic', 'Microsoft.ZuneVideo', 'Microsoft.WindowsMaps',
    'Microsoft.Wallet', 'Microsoft.PowerAutomateDesktop', 'Microsoft.Todos', 'Clipchamp.Clipchamp',
    'Microsoft.549981C3F5F10', 'MicrosoftTeams',
    '*CandyCrush*', '*king.com*', '*Disney*', '*Spotify*', '*TikTok*', '*Facebook*', '*Instagram*', '*Twitter*',
    '*Netflix*', '*PrimeVideo*', '*LinkedIn*', '*Duolingo*', '*Flipboard*', '*PicsArt*', '*Pandora*', '*Hulu*',
    '*Roblox*', '*FarmVille*', '*BubbleWitch*', '*MarchofEmpires*', '*PhotoshopExpress*', '*EclipseManager*', '*ActiproSoftware*'
)
$appsWin11 = @('Microsoft.BingSearch', 'Microsoft.Windows.DevHome', 'Microsoft.Copilot')
$appsXbox = @(
    'Microsoft.XboxApp', 'Microsoft.GamingApp', 'Microsoft.XboxGameOverlay', 'Microsoft.XboxGamingOverlay',
    'Microsoft.XboxIdentityProvider', 'Microsoft.XboxSpeechToTextOverlay', 'Microsoft.Xbox.TCUI'
)

# =====================================================================
#  AUDITORIA DE SEGURIDAD
#  Auditar solo LEE. Las correcciones son opcionales, se eligen una por una
#  y quedan guardadas para poder deshacerlas con la opcion R.
#  No reemplaza a un antivirus ni detecta malware avanzado (rootkits, etc.).
# =====================================================================
$Hallazgos = New-Object System.Collections.ArrayList
$InventarioAud = New-Object System.Collections.ArrayList
$Reporte = New-Object System.Collections.ArrayList
$Aud = @{ defender = $null }
$firmaCache = @{}

function Salida([string]$texto, [string]$color = 'Gray') {
    Write-Host $texto -ForegroundColor $color
    [void]$Reporte.Add($texto)
}

# Nivel: ok | revisar | problema | info | na   (info y na no cuentan para el puntaje)
function Agregar-Hallazgo {
    param($Cat, $Titulo, $Nivel, $Detalle = $null, $Peso = 1, $FixId = $null, $FixDesc = $null, $Seguro = $true, $Datos = $null)
    if ($null -eq $Detalle) { $Detalle = @() }
    [void]$Hallazgos.Add([pscustomobject]@{
        Cat = $Cat; Titulo = $Titulo; Nivel = $Nivel; Detalle = @($Detalle); Peso = $Peso
        FixId = $FixId; FixDesc = $FixDesc; Seguro = [bool]$Seguro; Datos = $Datos; Num = 0 })
}

function Chequear([string]$cat, [string]$titulo, [scriptblock]$bloque) {
    Write-Host "." -NoNewline -ForegroundColor DarkGray
    try { & $bloque }
    catch { Agregar-Hallazgo -Cat $cat -Titulo "${titulo}: no se pudo verificar" -Nivel 'na' -Detalle @($_.Exception.Message) }
}

function Ruta-Ejecutable([string]$cmd) {
    if (-not $cmd) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(.+?\.(exe|dll|bat|cmd|ps1|vbs|msc|com|scr))(\s|$)') { return $Matches[1] }
    return ($c -split '\s+')[0]
}

function Ruta-Sistema([string]$ruta) {
    if (-not $ruta) { return $false }
    return [regex]::IsMatch($ruta, '^[A-Za-z]:\\(Windows|Program Files|Program Files \(x86\))\\', 'IgnoreCase')
}

function Firma-Archivo($ruta) {
    if (-not $ruta -or -not (Test-Path -LiteralPath $ruta -PathType Leaf)) { return 'sin ruta' }
    if ($firmaCache.ContainsKey($ruta)) { return $firmaCache[$ruta] }
    $r = 'no verificable'
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $ruta
        if ($s.Status -eq 'Valid') { $r = ($s.SignerCertificate.Subject -replace '.*CN=([^,]+).*', '$1') }
        else { $r = "SIN FIRMA VALIDA ($($s.Status))" }
    } catch {}
    $firmaCache[$ruta] = $r
    return $r
}

function Es-Firmado($firma) { return -not (([string]$firma) -like 'SIN FIRMA*' -or $firma -eq 'sin ruta' -or $firma -eq 'no verificable') }

function Dns-Conocido([string]$ip) {
    if ($ip -match '^(10\.|192\.168\.|127\.|169\.254\.)' -or $ip -match '^172\.(1[6-9]|2[0-9]|3[01])\.') { return $true }
    if ($ip -match ':') { return [bool]($ip -match '^(fe80|fd|fc|::1)' -or $ip -match '^(2606:4700:4700::|2001:4860:4860::|2620:fe::|2a10:50c0::|2606:1a40:)') }
    $conocidos = @('1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112',
                   '208.67.222.222', '208.67.220.220', '94.140.14.14', '94.140.15.15', '94.140.14.140', '94.140.14.141', '76.76.2.2', '76.76.10.2', '76.76.2.0', '76.76.10.0')
    return ($conocidos -contains $ip)
}

function Lista-Corta($items, [int]$max = 8) {
    $arr = @($items)
    if ($arr.Count -le $max) { return $arr }
    return @($arr[0..($max - 1)]) + @("... y $($arr.Count - $max) mas (ver el informe completo)")
}

function Calcular-Puntaje {
    $suma = 0.0; $total = 0.0
    foreach ($h in $Hallazgos) {
        $v = $null
        if ($h.Nivel -eq 'ok') { $v = 1.0 } elseif ($h.Nivel -eq 'revisar') { $v = 0.5 } elseif ($h.Nivel -eq 'problema') { $v = 0.0 }
        if ($null -eq $v) { continue }
        $suma += $v * $h.Peso; $total += $h.Peso
    }
    if ($total -le 0) { return $null }
    return [int][math]::Round(100 * $suma / $total)
}

# ---------- Estado extra para deshacer (firewall y caracteristicas de Windows) ----------
function Guardar-Firewall($nombre) {
    foreach ($e in $Estado.firewall) { if ($e.Nombre -eq $nombre) { return } }
    $p = Get-NetFirewallProfile -Name $nombre
    [void]$Estado.firewall.Add([pscustomobject]@{ Nombre = $nombre; Enabled = $p.Enabled.ToString(); DefaultInboundAction = $p.DefaultInboundAction.ToString() })
}

function Guardar-Caracteristica($nombre) {
    if ($Estado.caracteristicas -contains $nombre) { return }
    [void]$Estado.caracteristicas.Add($nombre)
}

# ---------- Correcciones (cada una se identifica por FixId) ----------
function Aplicar-Correccion($h) {
    switch ($h.FixId) {
        'smb1' {
            Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' 0
            Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
        }
        'nla'        { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 1 }
        'autorun'    { Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 }
        'asistencia' { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0 }
        'llmnr'      { Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0 }
        'uac' {
            Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA' 1
            Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin' 5
        }
        'wuserv'   { Cambiar-Servicio 'wuauserv' 'Manual' }
        'realtime' { Set-MpPreference -DisableRealtimeMonitoring $false }
        'firmas'   { Update-MpSignature }
        'pua'      { Guardar-Defender; Set-MpPreference -PUAProtection Enabled }
        'firewall' {
            foreach ($p in @($h.Datos)) {
                Guardar-Firewall $p
                Set-NetFirewallProfile -Name $p -Enabled True -DefaultInboundAction Block
            }
        }
        'invitado' { Disable-LocalUser -SID ([System.Security.Principal.SecurityIdentifier]$h.Datos) }
        'ps2' {
            Guardar-Caracteristica 'MicrosoftWindowsPowerShellV2Root'
            Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart | Out-Null
        }
        default { throw "Correccion desconocida: $($h.FixId)" }
    }
}

# ---------- Los chequeos ----------
function Ejecutar-Chequeos {
    # ----- Windows y actualizaciones -----
    Chequear 'Windows' 'Windows Update' {
        $s = Get-Service -Name wuauserv
        if ($s.StartType -eq 'Disabled') {
            Agregar-Hallazgo 'Windows' 'Windows Update esta desactivado' 'problema' @('Sin este servicio Windows no recibe parches de seguridad.') 2 'wuserv' 'Pasa el servicio a Manual (arranque normal)'
        } else { Agregar-Hallazgo 'Windows' 'Windows Update habilitado' 'ok' }
    }
    Chequear 'Windows' 'Ultima actualizacion' {
        $hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if (-not $hf) { Agregar-Hallazgo 'Windows' 'Ultima actualizacion instalada: sin datos' 'na'; return }
        $dias = [int]((Get-Date) - [datetime]$hf.InstalledOn).TotalDays
        $det = @("Ultima: $($hf.HotFixID) del $(([datetime]$hf.InstalledOn).ToString('yyyy-MM-dd')) (hace $dias dias).")
        if ($dias -le 45) { Agregar-Hallazgo 'Windows' "Actualizaciones al dia (ultima hace $dias dias)" 'ok' $det 2 }
        elseif ($dias -le 90) { Agregar-Hallazgo 'Windows' "Ultima actualizacion hace $dias dias" 'revisar' $det 2 }
        else { Agregar-Hallazgo 'Windows' "Sin actualizaciones hace $dias dias" 'problema' ($det + @('Busca actualizaciones en Configuracion > Windows Update.')) 2 }
    }
    Chequear 'Windows' 'Reinicio pendiente' {
        $pend = @()
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pend += 'Windows Update' }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pend += 'Componentes de Windows' }
        if ($pend.Count -gt 0) { Agregar-Hallazgo 'Windows' 'Hay un reinicio pendiente' 'revisar' @("Pendiente por: $($pend -join ', '). Reinicia para completar parches.") }
        else { Agregar-Hallazgo 'Windows' 'Sin reinicios pendientes' 'ok' }
    }
    if (-not $esWin11) {
        Agregar-Hallazgo 'Windows' 'Windows 10: parches extendidos (ESU)' 'info' @('Windows 10 ya no recibe actualizaciones gratuitas.', 'Confirma en Configuracion > Actualizacion y seguridad que estas inscripto en ESU.')
    }
    Chequear 'Windows' 'UAC' {
        $p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        if ($p.EnableLUA -eq 0 -or $p.ConsentPromptBehaviorAdmin -eq 0) {
            Agregar-Hallazgo 'Windows' 'Control de cuentas (UAC) debilitado o apagado' 'problema' @('UAC pide confirmacion antes de cambios importantes. Requiere reiniciar para aplicar.') 2 'uac' 'Restablece UAC al valor recomendado'
        } else { Agregar-Hallazgo 'Windows' 'Control de cuentas (UAC) activo' 'ok' $null 2 }
    }
    Chequear 'Windows' 'SmartScreen' {
        $v = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -ErrorAction SilentlyContinue).SmartScreenEnabled
        $pol = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -ErrorAction SilentlyContinue).EnableSmartScreen
        if ($v -eq 'Off' -or $pol -eq 0) {
            Agregar-Hallazgo 'Windows' 'SmartScreen desactivado' 'revisar' @('SmartScreen avisa de archivos y sitios peligrosos. Activalo en Seguridad de Windows > Control de aplicaciones y navegador.')
        } else { Agregar-Hallazgo 'Windows' 'SmartScreen activo' 'ok' }
    }
    Chequear 'Windows' 'Autorun' {
        $v = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -ErrorAction SilentlyContinue).NoDriveTypeAutoRun
        if ($v -eq 255) { Agregar-Hallazgo 'Windows' 'Autorun desactivado en todas las unidades' 'ok' }
        else { Agregar-Hallazgo 'Windows' 'Autorun/Autoplay no esta bloqueado' 'revisar' @('Evita que un USB infectado ejecute programas al conectarlo.') 1 'autorun' 'Desactiva Autorun en todas las unidades' }
    }

    # ----- Antivirus -----
    Chequear 'Defender' 'Antivirus' {
        $av = @()
        try { $av = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntivirusProduct -ErrorAction Stop | ForEach-Object { $_.displayName }) } catch {}
        $mp = $null
        try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch {}
        $Aud.defender = $mp
        if (-not $mp -or -not $mp.AntivirusEnabled) {
            $otros = @($av | Where-Object { $_ -notmatch 'Defender' })
            if ($otros.Count -gt 0) {
                Agregar-Hallazgo 'Defender' "Antivirus: $($otros -join ', ')" 'ok' @('Defender esta apagado porque hay otro antivirus activo (es normal).') 3
            } else {
                Agregar-Hallazgo 'Defender' 'No hay antivirus activo' 'problema' @('Windows Defender esta apagado y no se detecta otro antivirus.') 3 'realtime' 'Activa la proteccion en tiempo real de Defender'
            }
            return
        }
        if (-not $mp.RealTimeProtectionEnabled) {
            Agregar-Hallazgo 'Defender' 'Proteccion en tiempo real apagada' 'problema' @('Defender no analiza archivos mientras los usas.') 3 'realtime' 'Activa la proteccion en tiempo real'
        } else { Agregar-Hallazgo 'Defender' 'Defender activo con proteccion en tiempo real' 'ok' $null 3 }
    }
    Chequear 'Defender' 'Firmas de Defender' {
        $mp = $Aud.defender
        if (-not $mp -or -not $mp.AntivirusEnabled) { return }
        $edad = [int]$mp.AntivirusSignatureAge
        if ($edad -le 3) { Agregar-Hallazgo 'Defender' "Firmas de Defender al dia ($edad dias)" 'ok' }
        elseif ($edad -le 7) { Agregar-Hallazgo 'Defender' "Firmas de Defender de hace $edad dias" 'revisar' @('Las definiciones de antivirus conviene tenerlas de menos de 3 dias.') 1 'firmas' 'Actualiza las firmas ahora' }
        else { Agregar-Hallazgo 'Defender' "Firmas de Defender desactualizadas ($edad dias)" 'problema' @('El antivirus no reconoce amenazas recientes.') 2 'firmas' 'Actualiza las firmas ahora' }
    }
    Chequear 'Defender' 'Proteccion contra alteraciones' {
        $mp = $Aud.defender
        if (-not $mp -or -not $mp.AntivirusEnabled) { return }
        if ($null -eq $mp.IsTamperProtected) { Agregar-Hallazgo 'Defender' 'Proteccion contra alteraciones: sin datos' 'na'; return }
        if ($mp.IsTamperProtected) { Agregar-Hallazgo 'Defender' 'Proteccion contra alteraciones (Tamper) activa' 'ok' }
        else { Agregar-Hallazgo 'Defender' 'Proteccion contra alteraciones (Tamper) apagada' 'revisar' @('Impide que programas maliciosos apaguen Defender. Se activa a mano en Seguridad de Windows > Proteccion antivirus.') }
    }
    Chequear 'Defender' 'Exclusiones de Defender' {
        if (-not $Aud.defender -or -not $Aud.defender.AntivirusEnabled) { return }
        $pref = Get-MpPreference
        $ex = @()
        foreach ($p in @($pref.ExclusionPath)) { if ($p) { $ex += "Ruta: $p" } }
        foreach ($p in @($pref.ExclusionProcess)) { if ($p) { $ex += "Proceso: $p" } }
        foreach ($p in @($pref.ExclusionExtension)) { if ($p) { $ex += "Extension: $p" } }
        if ($ex.Count -eq 0) { Agregar-Hallazgo 'Defender' 'Defender sin exclusiones' 'ok' }
        else {
            Agregar-Hallazgo 'Defender' "Defender tiene $($ex.Count) exclusion(es)" 'revisar' (@('Las exclusiones son un truco habitual del malware, pero tambien hay legitimas (juegos, desarrollo). Quita las que no reconozcas.') + (Lista-Corta $ex 10))
        }
    }
    Chequear 'Defender' 'Apps potencialmente no deseadas' {
        if (-not $Aud.defender -or -not $Aud.defender.AntivirusEnabled) { return }
        $pua = [int](Get-MpPreference).PUAProtection
        if ($pua -eq 1) { Agregar-Hallazgo 'Defender' 'Bloqueo de apps no deseadas (PUA) activo' 'ok' }
        else { Agregar-Hallazgo 'Defender' 'Bloqueo de apps no deseadas (PUA) apagado' 'revisar' @('Bloquea adware y programas que se instalan sin que los quieras.') 1 'pua' 'Activa el bloqueo de apps no deseadas' }
    }

    # ----- Red -----
    Chequear 'Red' 'Firewall' {
        $perfiles = @(Get-NetFirewallProfile)
        $apagados = @($perfiles | Where-Object { $_.Enabled.ToString() -ne 'True' } | ForEach-Object { $_.Name })
        $abiertos = @($perfiles | Where-Object { $_.DefaultInboundAction.ToString() -eq 'Allow' } | ForEach-Object { $_.Name })
        if ($apagados.Count -eq 0 -and $abiertos.Count -eq 0) {
            Agregar-Hallazgo 'Red' 'Firewall activo en los 3 perfiles' 'ok' $null 3
        } else {
            $det = @()
            if ($apagados.Count -gt 0) { $det += "Apagado en: $($apagados -join ', ')" }
            if ($abiertos.Count -gt 0) { $det += "Permite conexiones entrantes por defecto en: $($abiertos -join ', ')" }
            $afectados = @($apagados + $abiertos | Select-Object -Unique)
            Agregar-Hallazgo 'Red' 'Firewall debilitado' 'problema' $det 3 'firewall' 'Activa el firewall y bloquea entrantes por defecto' $true $afectados
        }
    }
    Chequear 'Red' 'Reglas de entrada' {
        $reglas = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow)
        $filtros = @(Get-NetFirewallApplicationFilter)
        $porId = @{}
        foreach ($r in $reglas) { $porId[[string]$r.Name] = $r }
        $externos = New-Object System.Collections.ArrayList
        $coinciden = 0
        foreach ($f in $filtros) {
            $id = [string]$f.InstanceID
            if (-not $porId.ContainsKey($id)) { continue }
            $coinciden++
            $prog = [Environment]::ExpandEnvironmentVariables([string]$f.Program)
            if ($prog -and $prog -ne 'Any' -and $prog -ne 'System' -and -not (Ruta-Sistema $prog)) { [void]$externos.Add("$($porId[$id].DisplayName) -> $prog") }
        }
        if ($coinciden -eq 0 -and $reglas.Count -gt 0) {
            # Plan B (mas lento): consultar el filtro de cada regla
            foreach ($r in $reglas) {
                $prog = [Environment]::ExpandEnvironmentVariables([string](Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r).Program)
                if ($prog -and $prog -ne 'Any' -and $prog -ne 'System' -and -not (Ruta-Sistema $prog)) { [void]$externos.Add("$($r.DisplayName) -> $prog") }
            }
        }
        foreach ($x in $externos) { [void]$InventarioAud.Add("[Regla de entrada] $x") }
        if ($externos.Count -eq 0) { Agregar-Hallazgo 'Red' 'Reglas de entrada: solo programas de Windows/Program Files' 'ok' }
        else { Agregar-Hallazgo 'Red' "$($externos.Count) regla(s) de entrada para programas externos" 'revisar' (@('Programas fuera de Windows y Program Files con permiso de entrada. Reconoce cada uno.') + (Lista-Corta ($externos | Sort-Object -Unique) 8)) }
    }
    Chequear 'Red' 'SMBv1' {
        $c = Get-SmbServerConfiguration
        if ($c.EnableSMB1Protocol) {
            Agregar-Hallazgo 'Red' 'SMBv1 activo' 'problema' @('Protocolo viejo y vulnerable (WannaCry). Desactivarlo puede afectar a equipos o NAS muy antiguos.') 2 'smb1' 'Desactiva SMBv1'
        } else { Agregar-Hallazgo 'Red' 'SMBv1 desactivado' 'ok' $null 2 }
    }
    Chequear 'Red' 'Escritorio remoto' {
        $ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        if ($ts.fDenyTSConnections -eq 1) { Agregar-Hallazgo 'Red' 'Escritorio remoto (RDP) desactivado' 'ok' $null 2; return }
        $nla = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication
        if ($nla -eq 1) {
            Agregar-Hallazgo 'Red' 'Escritorio remoto activado (con NLA)' 'revisar' @('Si no lo usas, desactivalo en Configuracion > Sistema > Escritorio remoto.')
        } else {
            Agregar-Hallazgo 'Red' 'Escritorio remoto activado SIN NLA' 'problema' @('Sin autenticacion a nivel de red es mas facil atacarlo por fuerza bruta.') 2 'nla' 'Exige NLA para el escritorio remoto'
        }
    }
    Chequear 'Red' 'WinRM' {
        if ((Get-Service -Name WinRM).Status -eq 'Running') { Agregar-Hallazgo 'Red' 'WinRM (administracion remota) en ejecucion' 'revisar' @('Si no administras esta PC a distancia, conviene que este detenido.') }
        else { Agregar-Hallazgo 'Red' 'WinRM detenido' 'ok' }
    }
    Chequear 'Red' 'Carpetas compartidas' {
        $comp = @(Get-SmbShare | Where-Object { -not $_.Special })
        if ($comp.Count -eq 0) { Agregar-Hallazgo 'Red' 'Sin carpetas compartidas propias' 'ok' }
        else { Agregar-Hallazgo 'Red' "$($comp.Count) carpeta(s) compartida(s)" 'revisar' (@('Confirma que quieres compartirlas y con quien.') + @($comp | ForEach-Object { "$($_.Name) -> $($_.Path)" })) }
    }
    Chequear 'Red' 'LLMNR' {
        $v = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction SilentlyContinue).EnableMulticast
        if ($v -eq 0) { Agregar-Hallazgo 'Red' 'LLMNR desactivado' 'ok' }
        else { Agregar-Hallazgo 'Red' 'LLMNR activo (endurecimiento opcional)' 'info' @('Se usa para ataques de suplantacion en redes locales. Desactivarlo puede afectar nombres de equipos de la red de casa.') 1 'llmnr' 'Desactiva LLMNR' $false }
    }
    Chequear 'Red' 'Servidores DNS' {
        $ips = @()
        foreach ($ad in @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })) {
            try { foreach ($d in @(Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ErrorAction Stop)) { $ips += @($d.ServerAddresses) } } catch {}
        }
        $ips = @($ips | Where-Object { $_ } | Select-Object -Unique)
        if ($ips.Count -eq 0) { Agregar-Hallazgo 'Red' 'Servidores DNS: sin datos' 'na'; return }
        $raros = @($ips | Where-Object { -not (Dns-Conocido $_) })
        if ($raros.Count -eq 0) { Agregar-Hallazgo 'Red' 'DNS: servidores conocidos o de la red local' 'ok' @("DNS en uso: $($ips -join ', ')") }
        else { Agregar-Hallazgo 'Red' 'DNS: servidor desconocido' 'revisar' @("DNS en uso: $($ips -join ', ')", "No reconocidos: $($raros -join ', ')", 'Un DNS cambiado puede desviarte a sitios falsos. Verifica que sea el de tu proveedor o uno que elegiste.') }
    }
    Chequear 'Red' 'Proxy' {
        $ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        if ($ie.ProxyEnable -eq 1 -or $ie.AutoConfigURL) {
            $det = @(); if ($ie.ProxyServer) { $det += "Proxy: $($ie.ProxyServer)" }; if ($ie.AutoConfigURL) { $det += "Script de proxy: $($ie.AutoConfigURL)" }
            Agregar-Hallazgo 'Red' 'Hay un proxy configurado' 'revisar' ($det + @('Si no lo configuraste vos o tu trabajo, puede ser malware desviando el trafico.'))
        } else { Agregar-Hallazgo 'Red' 'Sin proxy configurado' 'ok' }
    }
    Chequear 'Red' 'Archivo hosts' {
        $lineas = @(Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*#' })
        $raros = @($lineas | Where-Object { $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost\s*$' })
        if ($raros.Count -eq 0) { Agregar-Hallazgo 'Red' 'Archivo hosts sin entradas raras' 'ok' }
        else { Agregar-Hallazgo 'Red' "Archivo hosts con $($raros.Count) entrada(s) personalizada(s)" 'revisar' (@('Si usas una lista para bloquear publicidad es normal. Si no, revisalas.') + (Lista-Corta $raros 6)) }
    }

    # ----- Cuentas -----
    Chequear 'Cuentas' 'Administradores' {
        $adm = @(Get-LocalGroupMember -SID ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544') | ForEach-Object { $_.Name })
        if ($adm.Count -le 2) { Agregar-Hallazgo 'Cuentas' "Administradores locales: $($adm.Count)" 'ok' @("Miembros: $($adm -join ', ')") }
        else { Agregar-Hallazgo 'Cuentas' "Hay $($adm.Count) administradores locales" 'revisar' @("Miembros: $($adm -join ', ')", 'Cuantos menos administradores, mejor.') }
    }
    Chequear 'Cuentas' 'Invitado' {
        $g = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
        if ($g -and $g.Enabled) { Agregar-Hallazgo 'Cuentas' 'La cuenta Invitado esta activa' 'problema' @('Permite entrar sin contrasena.') 1 'invitado' 'Desactiva la cuenta Invitado (no se deshace desde la opcion R)' $true $g.SID.Value }
        else { Agregar-Hallazgo 'Cuentas' 'Cuenta Invitado desactivada' 'ok' }
    }
    Chequear 'Cuentas' 'Administrador integrado' {
        $a = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1
        if ($a -and $a.Enabled) { Agregar-Hallazgo 'Cuentas' 'La cuenta Administrador integrada esta activa' 'revisar' @('Suele estar desactivada. Si no la usas, desactivala (cuidado: no lo hagas si es tu unica cuenta de administrador).') }
        else { Agregar-Hallazgo 'Cuentas' 'Administrador integrado desactivado' 'ok' }
    }
    Chequear 'Cuentas' 'Contrasenas' {
        $sin = @(Get-LocalUser | Where-Object { $_.Enabled -and $_.PasswordRequired -eq $false } | ForEach-Object { $_.Name })
        if ($sin.Count -eq 0) { Agregar-Hallazgo 'Cuentas' 'Todas las cuentas activas exigen contrasena' 'ok' }
        else { Agregar-Hallazgo 'Cuentas' 'Cuentas que no exigen contrasena' 'revisar' @("Cuentas: $($sin -join ', ')", 'Ponele contrasena o PIN para que cualquiera no pueda entrar.') }
    }
    Chequear 'Cuentas' 'Inicio de sesion automatico' {
        $w = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        if ($w.AutoAdminLogon -eq '1' -and $w.DefaultPassword) {
            Agregar-Hallazgo 'Cuentas' 'Inicio automatico con la contrasena guardada en texto plano' 'problema' @('La contrasena esta legible en el registro. Desactiva el inicio automatico con netplwiz.') 1
        } elseif ($w.AutoAdminLogon -eq '1') {
            Agregar-Hallazgo 'Cuentas' 'Inicio de sesion automatico activado' 'info' @('No hay contrasena guardada en texto plano, pero cualquiera con acceso fisico entra.')
        } else { Agregar-Hallazgo 'Cuentas' 'Inicio de sesion automatico desactivado' 'ok' }
    }

    # ----- Persistencia (lugares donde se esconde el malware) -----
    Chequear 'Persistencia' 'Puertos en escucha' {
        $filas = New-Object System.Collections.ArrayList
        foreach ($c in @(Get-NetTCPConnection -State Listen)) {
            $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
            $ruta = $null
            if ($p) { try { $ruta = $p.Path } catch {} }
            if ($p) { $nombre = $p.ProcessName } else { $nombre = 'desconocido' }
            [void]$filas.Add([pscustomobject]@{ Puerto = $c.LocalPort; Dir = $c.LocalAddress; Proceso = $nombre; Ruta = $ruta; Firma = (Firma-Archivo $ruta) })
        }
        foreach ($f in ($filas | Sort-Object Puerto)) { [void]$InventarioAud.Add(("[Puerto] {0,-6} {1,-16} {2,-22} {3} | {4}" -f $f.Puerto, $f.Dir, $f.Proceso, $f.Ruta, $f.Firma)) }
        $sinFirma = @($filas | Where-Object { $_.Ruta -and -not (Es-Firmado $_.Firma) })
        if ($sinFirma.Count -eq 0) { Agregar-Hallazgo 'Persistencia' "Puertos en escucha: $($filas.Count), todos de programas firmados" 'ok' }
        else {
            $det = @('Programas escuchando conexiones sin firma digital valida. Pueden ser legitimos, pero reconoce cada uno.')
            foreach ($g in ($sinFirma | Group-Object Proceso, Ruta)) { $det += "$($g.Group[0].Proceso) (puertos $(($g.Group | ForEach-Object { $_.Puerto } | Sort-Object -Unique) -join ', ')) -> $($g.Group[0].Ruta)" }
            Agregar-Hallazgo 'Persistencia' "$(@($sinFirma | Group-Object Proceso, Ruta).Count) programa(s) en escucha sin firma digital" 'revisar' (Lista-Corta $det 9)
        }
    }
    Chequear 'Persistencia' 'Tareas programadas' {
        $sosp = New-Object System.Collections.ArrayList
        foreach ($t in @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })) {
            foreach ($a in @($t.Actions)) {
                if (-not $a.Execute) { continue }
                $exe = Ruta-Ejecutable ([string]$a.Execute)
                [void]$InventarioAud.Add("[Tarea] $($t.TaskPath)$($t.TaskName) -> $($a.Execute) $($a.Arguments)")
                if ($exe -and -not (Ruta-Sistema $exe) -and (Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue)) {
                    $firma = Firma-Archivo $exe
                    if (-not (Es-Firmado $firma)) { [void]$sosp.Add("$($t.TaskName) -> $exe") }
                }
            }
        }
        if ($sosp.Count -eq 0) { Agregar-Hallazgo 'Persistencia' 'Tareas programadas ajenas a Microsoft: sin sospechosas' 'ok' }
        else { Agregar-Hallazgo 'Persistencia' "$($sosp.Count) tarea(s) programada(s) sin firma fuera de Windows/Program Files" 'revisar' (@('Las tareas programadas son una forma comun de que el malware se reinicie solo.') + (Lista-Corta $sosp 8)) }
    }
    Chequear 'Persistencia' 'Servicios' {
        $sosp = New-Object System.Collections.ArrayList
        foreach ($s in @(Get-CimInstance Win32_Service | Where-Object { $_.PathName })) {
            $exe = Ruta-Ejecutable $s.PathName
            if (-not $exe -or $exe -match '^[A-Za-z]:\\Windows\\') { continue }
            [void]$InventarioAud.Add("[Servicio] $($s.Name) ($($s.State)) -> $($s.PathName)")
            if (-not (Ruta-Sistema $exe) -and (Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue)) {
                $firma = Firma-Archivo $exe
                if (-not (Es-Firmado $firma)) { [void]$sosp.Add("$($s.Name) -> $exe") }
            }
        }
        if ($sosp.Count -eq 0) { Agregar-Hallazgo 'Persistencia' 'Servicios fuera de Windows: todos firmados o en Program Files' 'ok' }
        else { Agregar-Hallazgo 'Persistencia' "$($sosp.Count) servicio(s) sin firma fuera de Windows/Program Files" 'revisar' (Lista-Corta $sosp 8) }
    }
    Chequear 'Persistencia' 'Programas de inicio' {
        $sosp = New-Object System.Collections.ArrayList
        $wsh = $null
        foreach ($i in @(Obtener-Inicio | Where-Object { -not $_.Desactivado })) {
            $cmd = $i.Comando
            if ($cmd -like '*.lnk') {
                try { if (-not $wsh) { $wsh = New-Object -ComObject WScript.Shell }; $cmd = $wsh.CreateShortcut($cmd).TargetPath } catch {}
            }
            $exe = Ruta-Ejecutable $cmd
            [void]$InventarioAud.Add("[Inicio] $($i.Nombre) ($($i.Origen)) -> $($i.Comando)")
            if ($exe -and -not (Ruta-Sistema $exe) -and (Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue)) {
                if (-not (Es-Firmado (Firma-Archivo $exe))) { [void]$sosp.Add("$($i.Nombre) ($($i.Origen)) -> $exe") }
            }
        }
        if ($sosp.Count -eq 0) { Agregar-Hallazgo 'Persistencia' 'Programas de inicio: todos firmados o de sistema' 'ok' }
        else { Agregar-Hallazgo 'Persistencia' "$($sosp.Count) programa(s) de inicio sin firma digital" 'revisar' (@('Muchas herramientas legitimas pequenas no estan firmadas. Reconoce cada una; la opcion 9 permite desactivarlas.') + (Lista-Corta $sosp 8)) }
    }
    Chequear 'Persistencia' 'Winlogon' {
        $w = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $shellOk = (-not $w.Shell) -or ($w.Shell -ieq 'explorer.exe')
        $uiOk = (-not $w.Userinit) -or ((([string]$w.Userinit) -replace ',$', '') -ieq "$env:SystemRoot\system32\userinit.exe")
        if ($shellOk -and $uiOk) { Agregar-Hallazgo 'Persistencia' 'Winlogon (Shell y Userinit) normal' 'ok' $null 2 }
        else { Agregar-Hallazgo 'Persistencia' 'Winlogon modificado (Shell o Userinit)' 'problema' @("Shell: $($w.Shell)", "Userinit: $($w.Userinit)", 'Es un lugar clasico donde el malware se instala para arrancar con Windows.') 2 }
    }
    Chequear 'Persistencia' 'AppInit_DLLs' {
        $usados = @()
        foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
            $v = (Get-ItemProperty $k -ErrorAction SilentlyContinue).AppInit_DLLs
            if ($v) { $usados += $v }
        }
        if ($usados.Count -eq 0) { Agregar-Hallazgo 'Persistencia' 'AppInit_DLLs vacio' 'ok' }
        else { Agregar-Hallazgo 'Persistencia' 'AppInit_DLLs en uso' 'problema' (@('Carga DLLs dentro de todos los programas. Rara vez es legitimo.') + $usados) 2 }
    }
    Chequear 'Persistencia' 'Suscripciones WMI' {
        $c = @(Get-CimInstance -Namespace 'root\subscription' -ClassName __EventConsumer | Where-Object { $_.Name -ne 'SCM Event Log Consumer' })
        if ($c.Count -eq 0) { Agregar-Hallazgo 'Persistencia' 'Sin suscripciones WMI persistentes' 'ok' }
        else { Agregar-Hallazgo 'Persistencia' "$($c.Count) suscripcion(es) WMI persistente(s)" 'revisar' (@('Tecnica de persistencia poco comun en equipos de casa.') + @($c | ForEach-Object { "$($_.Name) ($($_.CimClass.CimClassName))" })) }
    }
    Chequear 'Persistencia' 'Image File Execution Options' {
        $base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        $dbg = @()
        foreach ($k in @(Get-ChildItem $base)) {
            $d = (Get-ItemProperty $k.PSPath).Debugger
            if ($d -and $d -notmatch 'vsjitdebugger') { $dbg += "$($k.PSChildName) -> $d" }
        }
        if ($dbg.Count -eq 0) { Agregar-Hallazgo 'Persistencia' 'Sin redirecciones de ejecucion (IFEO)' 'ok' }
        else { Agregar-Hallazgo 'Persistencia' "$($dbg.Count) redireccion(es) de ejecucion (IFEO)" 'revisar' (@('Hace que un programa se ejecute en lugar de otro. Lo usan algunas herramientas (p. ej. reemplazo del Administrador de tareas), pero tambien el malware.') + $dbg) }
    }

    # ----- Cifrado y hardware -----
    Chequear 'Hardware' 'TPM' {
        $t = Get-Tpm
        if (-not $t.TpmPresent) { Agregar-Hallazgo 'Hardware' 'TPM: no disponible en este equipo (no aplica)' 'na' @('Sin TPM no hay BitLocker automatico ni Windows 11 oficial. Es una limitacion del hardware, no un fallo.') }
        elseif ($t.TpmReady) { Agregar-Hallazgo 'Hardware' 'TPM presente y listo' 'ok' }
        else { Agregar-Hallazgo 'Hardware' 'TPM presente pero no inicializado' 'info' }
    }
    Chequear 'Hardware' 'Secure Boot' {
        $sb = $null
        try { $sb = Confirm-SecureBootUEFI } catch { Agregar-Hallazgo 'Hardware' 'Secure Boot: no disponible (BIOS clasica, no aplica)' 'na'; return }
        if ($sb) { Agregar-Hallazgo 'Hardware' 'Secure Boot activo' 'ok' }
        else { Agregar-Hallazgo 'Hardware' 'Secure Boot desactivado' 'revisar' @('Se activa desde el BIOS/UEFI. Protege contra malware que se carga antes de Windows.') }
    }
    Chequear 'Hardware' 'BitLocker' {
        if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) { Agregar-Hallazgo 'Hardware' 'BitLocker: no disponible en esta edicion de Windows (no aplica)' 'na'; return }
        $tpm = $null; try { $tpm = Get-Tpm } catch {}
        $v = Get-BitLockerVolume -MountPoint $env:SystemDrive
        if ($v.ProtectionStatus.ToString() -eq 'On') { Agregar-Hallazgo 'Hardware' 'Disco del sistema cifrado con BitLocker' 'ok' }
        elseif ($tpm -and $tpm.TpmPresent -and $equipo.Portatil) { Agregar-Hallazgo 'Hardware' 'Disco sin cifrar en un portatil' 'revisar' @('Si te roban el equipo, quien tenga el disco puede leer tus archivos. Activa BitLocker y guarda la clave de recuperacion.') }
        else { Agregar-Hallazgo 'Hardware' 'BitLocker desactivado' 'info' @('Cifrar el disco protege ante robo fisico. Requiere TPM o configuracion especial.') }
    }

    # ----- PowerShell y eventos -----
    Chequear 'PowerShell' 'PowerShell 2.0' {
        $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root
        if ($f -and $f.State.ToString() -eq 'Enabled') {
            Agregar-Hallazgo 'PowerShell' 'PowerShell 2.0 habilitado' 'revisar' @('Version vieja sin las protecciones modernas; los atacantes la usan para saltarse controles. Casi nadie la necesita.') 1 'ps2' 'Desactiva PowerShell 2.0 (se puede reactivar con la opcion R)'
        } else { Agregar-Hallazgo 'PowerShell' 'PowerShell 2.0 desactivado' 'ok' }
    }
    Chequear 'Eventos' 'Inicios de sesion fallidos' {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = (Get-Date).AddHours(-24) } -ErrorAction SilentlyContinue)
        if ($ev.Count -gt 20) { Agregar-Hallazgo 'Eventos' "$($ev.Count) intentos de inicio de sesion fallidos en 24 h" 'revisar' @('Muchos intentos seguidos pueden ser un ataque de fuerza bruta (por ejemplo contra el escritorio remoto).') }
        else { Agregar-Hallazgo 'Eventos' "Inicios de sesion fallidos en 24 h: $($ev.Count)" 'ok' }
    }
    Chequear 'Windows' 'Asistencia remota' {
        $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -ErrorAction SilentlyContinue).fAllowToGetHelp
        if ($v -eq 0) { Agregar-Hallazgo 'Windows' 'Asistencia remota desactivada' 'ok' }
        else { Agregar-Hallazgo 'Windows' 'Asistencia remota permitida' 'revisar' @('Permite que alguien se conecte para ayudarte si le das la invitacion. Si no la usas, desactivala.') 1 'asistencia' 'Desactiva la asistencia remota' }
    }
}

# ---------- Presentacion ----------
function Mostrar-Hallazgos {
    $n = 0
    foreach ($h in $Hallazgos) { if ($h.FixId -and $h.Nivel -ne 'ok') { $n++; $h.Num = $n } }
    $grupos = @(
        @{ Nivel = 'problema'; Titulo = 'PROBLEMAS';                  Color = 'Red' },
        @{ Nivel = 'revisar';  Titulo = 'PARA REVISAR';               Color = 'Yellow' },
        @{ Nivel = 'ok';       Titulo = 'CORRECTO';                   Color = 'Green' },
        @{ Nivel = 'info';     Titulo = 'INFORMACION';                Color = 'Cyan' },
        @{ Nivel = 'na';       Titulo = 'NO APLICA / NO VERIFICABLE'; Color = 'DarkGray' }
    )
    foreach ($g in $grupos) {
        $lista = @($Hallazgos | Where-Object { $_.Nivel -eq $g.Nivel })
        if ($lista.Count -eq 0) { continue }
        Salida ""
        Salida ("--- {0} ({1}) ---" -f $g.Titulo, $lista.Count) $g.Color
        foreach ($h in $lista) {
            $tag = ''
            if ($h.Num -gt 0) { $tag = "  [C$($h.Num)]" }
            Salida ("  * {0}{1}" -f $h.Titulo, $tag) $g.Color
            if ($g.Nivel -ne 'ok') {
                foreach ($d in @($h.Detalle)) { Salida ("      {0}" -f $d) 'Gray' }
                if ($h.Num -gt 0) {
                    if ($h.Seguro) { $r = 'seguro' } else { $r = 'con efecto secundario: se elige a mano' }
                    Salida ("      Correccion: {0} [{1}]" -f $h.FixDesc, $r) 'DarkGray'
                }
            }
        }
    }
    $cnt = @{ problema = 0; revisar = 0; ok = 0 }
    foreach ($h in $Hallazgos) { if ($cnt.ContainsKey($h.Nivel)) { $cnt[$h.Nivel]++ } }
    $pun = Calcular-Puntaje
    Salida ""
    Salida "===== RESULTADO =====" 'Cyan'
    if ($null -ne $pun) { Salida ("  Puntaje orientativo: {0}/100" -f $pun) 'Cyan' }
    Salida ("  Problemas: {0}   Para revisar: {1}   Correctos: {2}" -f $cnt.problema, $cnt.revisar, $cnt.ok) 'Cyan'
    Salida "  El puntaje es orientativo: revisa la configuracion, no reemplaza a un antivirus." 'DarkGray'
}

function Guardar-Reporte {
    try {
        # El informe queda en la carpeta temporal; se guarda donde quieras al cerrar el programa (o con el boton de la ventana)
        if ($AuditarJson) { $ruta = [System.IO.Path]::ChangeExtension($AuditarJson, '.txt') } else { $ruta = $RutaInformeTemp }
        $todo = New-Object System.Collections.ArrayList
        [void]$todo.Add("AUDITORIA DE SEGURIDAD - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm') - $nombreSO build $($ver.Build) - v$ScriptVersion")
        foreach ($l in $Reporte) { [void]$todo.Add($l) }
        if ($InventarioAud.Count -gt 0) {
            [void]$todo.Add(""); [void]$todo.Add("===== INVENTARIO (para revision manual) =====")
            foreach ($l in ($InventarioAud | Sort-Object)) { [void]$todo.Add($l) }
        }
        Set-Content -Path $ruta -Value $todo -Encoding UTF8
        Write-Host "  El informe completo y el inventario se incluyen cuando guardes el registro de la sesion." -ForegroundColor DarkGray
    } catch { Write-Host "  [aviso] No se pudo preparar el informe: $($_.Exception.Message)" -ForegroundColor Yellow }
}

function Ejecutar-Auditoria {
    $Hallazgos.Clear(); $InventarioAud.Clear(); $Reporte.Clear(); $Aud.defender = $null
    Titulo "Auditoria de seguridad (solo lectura: no cambia nada)"
    Write-Host "  Analizando, puede tardar uno o dos minutos " -NoNewline -ForegroundColor DarkGray
    Ejecutar-Chequeos
    Write-Host ""
    Mostrar-Hallazgos
    Guardar-Reporte
    if ($AuditarJson) { Exportar-Auditoria-Json $AuditarJson }
}

# ---------- Punto de restauracion (se crea una sola vez por corrida) ----------
function Crear-PuntoRestauracion {
    if ($Cuenta.punto) { return $true }
    Titulo "Punto de restauracion"
    if ($Simular) {
        Write-Host "  [simulado] Crear y verificar punto de restauracion" -ForegroundColor DarkGray
        return $true
    }
    if ($OmitirPuntoRestauracion) {
        Write-Host "  [aviso] Se omite el punto de restauracion (modo de prueba)." -ForegroundColor Yellow
        $Cuenta.punto = $true
        return $true
    }
    $rutaSR = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $freqOriginal = (Get-ItemProperty -Path $rutaSR -Name 'SystemRestorePointCreationFrequency' -ErrorAction SilentlyContinue).SystemRestorePointCreationFrequency
    $continuar = $true
    try {
        Enable-ComputerRestore -Drive "$env:SystemDrive\" | Out-Null
        # Windows solo permite 1 punto cada 24 h: se levanta ese limite temporalmente
        Set-ItemProperty -Path $rutaSR -Name 'SystemRestorePointCreationFrequency' -Value 0 -Type DWord
        $descripcion = "Antes de optimizar $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
        Checkpoint-Computer -Description $descripcion -RestorePointType MODIFY_SETTINGS | Out-Null
        $ultimo = Get-ComputerRestorePoint | Sort-Object SequenceNumber | Select-Object -Last 1
        if ($ultimo.Description -ne $descripcion) { throw "No se pudo confirmar la creacion del punto." }
        $Cuenta.punto = $true
        Write-Host "  [ok] Punto de restauracion #$($ultimo.SequenceNumber): $($ultimo.Description)" -ForegroundColor Green
    } catch {
        Write-Host "  [error] No se pudo crear el punto de restauracion: $($_.Exception.Message)" -ForegroundColor Red
        if (-not (Preguntar-SN "Continuar SIN punto de restauracion?" $false)) { $continuar = $false } else { $Cuenta.punto = $true }
    } finally {
        # Se deja el limite de 24 h como estaba
        if ($null -eq $freqOriginal) { Remove-ItemProperty -Path $rutaSR -Name 'SystemRestorePointCreationFrequency' -ErrorAction SilentlyContinue }
        else { Set-ItemProperty -Path $rutaSR -Name 'SystemRestorePointCreationFrequency' -Value $freqOriginal }
    }
    return $continuar
}

function Vaciar($ruta) {
    if (Test-Path $ruta) {
        Hacer "Limpiar $ruta" {
            $ErrorActionPreference = 'SilentlyContinue'
            Get-ChildItem -Path $ruta -Force | Remove-Item -Recurse -Force
        }
    }
}

# =====================================================================
#  VENTANA GRAFICA (Windows Forms) + INSTALADOR DE APLICACIONES (winget)
#  Las tareas largas se ejecutan en un proceso aparte (oculto) y la ventana
#  muestra su salida en vivo, asi que no se congela y se puede cancelar.
# =====================================================================
$GUI = @{ proc = $null; log = $null; err = $null; pos = 0; buf = ''; enc = $null; alTerminar = $null; ocupado = $false
        jsonAud = $null; cargando = $false; checks = @{}; apps = @{} }

# Convierte secuencias \uXXXX y \n en caracteres reales (asi el archivo queda en ASCII puro)
function U([string]$s) { return [regex]::Unescape($s) }

# Pregunta S/N. Con -SinPreguntas (ventana grafica) no pregunta y usa el valor por defecto.
function Preguntar-SN([string]$texto, [bool]$porDefecto = $false) {
    if ($SinPreguntas) {
        if ($porDefecto) { $r = 'S' } else { $r = 'N' }
        Write-Host "  (sin preguntas) $texto -> $r" -ForegroundColor DarkGray
        return $porDefecto
    }
    return ((Read-Host "$texto (S/N)") -match '^[sS]')
}

# ---------- Catalogos ----------
function Op($id, $texto, $desc, $riesgo, $rev, $def = $false) {
    [pscustomobject]@{ Id = $id; Texto = (U $texto); Desc = (U $desc); Riesgo = (U $riesgo); Rev = (U $rev); Default = $def }
}
function App($id, $nombre, $grupo, $desc, $fuente = '', $web = '') {
    [pscustomobject]@{ Id = $id; Nombre = (U $nombre); Grupo = (U $grupo); Desc = (U $desc); Fuente = $fuente; Web = $web }
}

$CatalogoOpciones = @(
    (Op 'Optimizar' 'Optimizar (cambios recomendados)' 'Quita apps preinstaladas innecesarias, ajusta servicios y tareas de telemetr\u00eda, apaga la publicidad y los efectos visuales pesados, y limpia archivos temporales. En Windows 11 tambi\u00e9n apaga Widgets, Chat y Copilot. Antes crea un punto de restauraci\u00f3n.' 'Bajo' 'S\u00ed (opci\u00f3n Restaurar), salvo las apps eliminadas' $true),
    (Op 'QuitarXbox' 'Quitar las apps de Xbox' 'Elimina Xbox, la barra de juegos y sus componentes. Si juegas con juegos de la Tienda de Microsoft o Game Pass, no la marques.' 'Bajo' 'Parcial (las apps se reinstalan desde la Tienda)'),
    (Op 'DesactivarHibernacion' 'Desactivar la hibernaci\u00f3n' 'Libera varios GB de disco (borra hiberfil.sys) pero desactiva tambi\u00e9n el inicio r\u00e1pido de Windows.' 'Bajo' 'S\u00ed'),
    (Op 'DesactivarIndexacion' 'Desactivar la indexaci\u00f3n de b\u00fasqueda' 'Detiene el indexador. Ahorra RAM y disco (\u00fatil en discos mec\u00e1nicos) pero la b\u00fasqueda de archivos del Inicio ser\u00e1 m\u00e1s lenta.' 'Bajo' 'S\u00ed'),
    (Op 'MaxRendimiento' 'Plan de energ\u00eda: M\u00e1ximo rendimiento' 'La CPU no baja de velocidad cuando est\u00e1 inactiva. M\u00e1s fluidez, pero consume m\u00e1s bater\u00eda y calienta m\u00e1s. En port\u00e1tiles conviene usarlo enchufado.' 'Con efectos secundarios' 'S\u00ed'),
    (Op 'ReducirDefender' 'Defender: menos uso de CPU' 'Limita los an\u00e1lisis de Defender al 20% de CPU y los pasa a cuando la PC est\u00e1 inactiva. La protecci\u00f3n en tiempo real sigue activa; los an\u00e1lisis tardan m\u00e1s.' 'Bajo' 'S\u00ed'),
    (Op 'PoliticaActualizaciones' 'Pol\u00edtica de actualizaciones (Security Recommended)' 'Sin drivers desde Windows Update, sin reinicio autom\u00e1tico con la sesi\u00f3n abierta, funciones diferidas 365 d\u00edas y calidad 4 d\u00edas. Las actualizaciones de seguridad siguen llegando. Puede aparecer el aviso administrado por tu organizaci\u00f3n.' 'Con efectos secundarios' 'S\u00ed'),
    (Op 'OptimizarDisco' 'Disco: salud y optimizaci\u00f3n (TRIM o desfragmentar)' 'Muestra la salud del disco y hace TRIM en SSD o desfragmenta en discos mec\u00e1nicos (puede tardar bastante).' 'Bajo' 'No aplica'),
    (Op 'LimpiezaProfunda' 'Limpieza profunda' 'Borra la cach\u00e9 de Chrome, Edge, Brave y Firefox, miniaturas y volcados de memoria. No toca contrase\u00f1as ni sesiones. Los navegadores deben estar cerrados.' 'Bajo' 'No (son archivos temporales)'),
    (Op 'Mantenimiento' 'Mantenimiento del sistema (DISM + SFC)' 'Repara archivos da\u00f1ados de Windows. Tarda bastante y necesita internet para descargar componentes.' 'Bajo' 'No aplica'),
    (Op 'SeguridadExtra' 'Seguridad extra' 'Bloquea apps potencialmente no deseadas en Defender, desactiva SMBv1, Autorun y la asistencia remota. SMBv1 puede afectar a equipos o NAS muy viejos.' 'Con efectos secundarios' 'S\u00ed'),
    (Op 'AhorroRam' 'Ahorro extra de RAM' 'Edge y Chrome no siguen en segundo plano y la b\u00fasqueda del Inicio no usa Bing. Pueden aparecer avisos de administrado por tu organizaci\u00f3n en los navegadores.' 'Bajo' 'S\u00ed'),
    (Op 'DesactivarOneDrive' 'Desactivar OneDrive (solo si NO lo usas)' 'Desactiva la sincronizaci\u00f3n de OneDrive. Si tienes archivos solo en la nube dejar\u00e1n de estar disponibles: por eso se te pregunta antes si hay una cuenta iniciada.' 'Con efectos secundarios' 'S\u00ed')
)

$CatalogoApps = @(
    (App 'Google.Chrome' 'Google Chrome' 'Navegadores' 'Navegador de Google. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Brave.Brave' 'Brave' 'Navegadores' 'Navegador con bloqueo de publicidad integrado. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Mozilla.Firefox' 'Firefox' 'Navegadores' 'Navegador de Mozilla. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Opera.Opera' 'Opera' 'Navegadores' 'Navegador Opera. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Opera.OperaGX' 'Opera GX' 'Navegadores' 'Versi\u00f3n de Opera pensada para jugadores. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Discord.Discord' 'Discord' 'Comunicaci\u00f3n y correo' 'Chat de voz y texto. Se instala con winget desde el sitio oficial del fabricante.'),
    (App '9NKSQGP7F2NH' 'WhatsApp' 'Comunicaci\u00f3n y correo' 'WhatsApp de escritorio. No est\u00e1 en el repositorio principal de winget: se instala desde Microsoft Store (necesita la Tienda funcionando).' 'msstore' 'https://www.whatsapp.com/download'),
    (App 'Telegram.TelegramDesktop' 'Telegram' 'Comunicaci\u00f3n y correo' 'Mensajer\u00eda Telegram Desktop. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'OpenWhisperSystems.Signal' 'Signal' 'Comunicaci\u00f3n y correo' 'Mensajer\u00eda cifrada Signal. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Mozilla.Thunderbird' 'Thunderbird (correo)' 'Comunicaci\u00f3n y correo' 'Cliente de correo de Mozilla. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Zoom.Zoom' 'Zoom' 'Reuniones y videollamadas' 'Videollamadas y reuniones Zoom. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Microsoft.Teams' 'Microsoft Teams' 'Reuniones y videollamadas' 'Reuniones y chat de Microsoft Teams. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'SlackTechnologies.Slack' 'Slack' 'Reuniones y videollamadas' 'Mensajer\u00eda para equipos de trabajo. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Cisco.Webex' 'Webex' 'Reuniones y videollamadas' 'Videollamadas de Cisco Webex. Se instala con winget desde el sitio oficial del fabricante.'),
    (App '7zip.7zip' '7-Zip' 'Compresi\u00f3n de archivos' 'Compresor gratuito y de c\u00f3digo abierto: crea y abre ZIP, 7z y extrae RAR, entre otros. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'RARLab.WinRAR' 'WinRAR' 'Compresi\u00f3n de archivos' 'Compresor RAR y ZIP. Es de pago con un per\u00edodo de prueba. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Giorgiotani.Peazip' 'PeaZip' 'Compresi\u00f3n de archivos' 'Compresor gratuito con interfaz sencilla. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Adobe.Acrobat.Reader.64-bit' 'Adobe Acrobat Reader' 'PDF y oficina' 'Lector de PDF de Adobe (64 bits). Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'SumatraPDF.SumatraPDF' 'SumatraPDF' 'PDF y oficina' 'Lector de PDF muy liviano y r\u00e1pido. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Foxit.FoxitReader' 'Foxit PDF Reader' 'PDF y oficina' 'Lector de PDF de Foxit. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'TheDocumentFoundation.LibreOffice' 'LibreOffice' 'PDF y oficina' 'Suite de oficina gratuita: documentos, planillas y presentaciones. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Notepad++.Notepad++' 'Notepad++' 'PDF y oficina' 'Editor de texto y c\u00f3digo. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Obsidian.Obsidian' 'Obsidian' 'PDF y oficina' 'Notas en Markdown. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'VideoLAN.VLC' 'VLC' 'Multimedia' 'Reproductor que abre casi cualquier formato de audio y video. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'OBSProject.OBSStudio' 'OBS Studio' 'Multimedia' 'Grabaci\u00f3n y transmisi\u00f3n de pantalla. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Spotify.Spotify' 'Spotify' 'Multimedia' 'M\u00fasica en streaming. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Audacity.Audacity' 'Audacity' 'Multimedia' 'Editor de audio gratuito. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'HandBrake.HandBrake' 'HandBrake' 'Multimedia' 'Conversor de video. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'GIMP.GIMP' 'GIMP' 'Multimedia' 'Editor de im\u00e1genes gratuito. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Microsoft.PowerToys' 'PowerToys' 'Utilidades' 'Herramientas extra de Microsoft para Windows. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'voidtools.Everything' 'Everything (b\u00fasqueda)' 'Utilidades' 'B\u00fasqueda instant\u00e1nea de archivos. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'WinDirStat.WinDirStat' 'WinDirStat (uso del disco)' 'Utilidades' 'Muestra qu\u00e9 ocupa espacio en el disco. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'CPUID.CPU-Z' 'CPU-Z' 'Utilidades' 'Informaci\u00f3n detallada del procesador y la memoria. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'TechPowerUp.GPU-Z' 'GPU-Z' 'Utilidades' 'Informaci\u00f3n de la placa de video. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'CrystalDewWorld.CrystalDiskInfo' 'CrystalDiskInfo' 'Utilidades' 'Estado de salud del disco (SMART). Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'ShareX.ShareX' 'ShareX' 'Utilidades' 'Capturas y grabaciones de pantalla. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Greenshot.Greenshot' 'Greenshot' 'Utilidades' 'Capturas de pantalla sencillas. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'qBittorrent.qBittorrent' 'qBittorrent' 'Utilidades' 'Cliente de torrents sin publicidad. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Rufus.Rufus' 'Rufus (USB booteable)' 'Utilidades' 'Crea USB de instalaci\u00f3n de Windows u otros sistemas. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Balena.Etcher' 'balenaEtcher' 'Utilidades' 'Graba im\u00e1genes en USB y tarjetas SD. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'AnyDesk.AnyDesk' 'AnyDesk' 'Acceso remoto' 'Control remoto de otra PC. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'TeamViewer.TeamViewer' 'TeamViewer' 'Acceso remoto' 'Control remoto y soporte a distancia. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Bitwarden.Bitwarden' 'Bitwarden' 'Seguridad y contrase\u00f1as' 'Administrador de contrase\u00f1as gratuito. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'KeePassXCTeam.KeePassXC' 'KeePassXC' 'Seguridad y contrase\u00f1as' 'Administrador de contrase\u00f1as local, sin nube. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Malwarebytes.Malwarebytes' 'Malwarebytes' 'Seguridad y contrase\u00f1as' 'An\u00e1lisis adicional de malware, para usar junto con Defender. La versi\u00f3n gratuita es manual. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Google.GoogleDrive' 'Google Drive' 'Almacenamiento en la nube' 'Sincroniza archivos con Google Drive. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Dropbox.Dropbox' 'Dropbox' 'Almacenamiento en la nube' 'Sincroniza archivos con Dropbox. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Microsoft.VisualStudioCode' 'Visual Studio Code' 'Desarrollo' 'Editor de c\u00f3digo de Microsoft. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Git.Git' 'Git' 'Desarrollo' 'Control de versiones. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Python.Python.3.12' 'Python 3.12' 'Desarrollo' 'Lenguaje Python. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'OpenJS.NodeJS.LTS' 'Node.js (LTS)' 'Desarrollo' 'Entorno de ejecuci\u00f3n de JavaScript, versi\u00f3n estable. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Valve.Steam' 'Steam' 'Juegos' 'Tienda y lanzador de juegos de Valve. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'EpicGames.EpicGamesLauncher' 'Epic Games Launcher' 'Juegos' 'Tienda y lanzador de Epic Games. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Blizzard.BattleNet' 'Battle.net' 'Juegos' 'Lanzador de Blizzard. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'GOG.Galaxy' 'GOG Galaxy' 'Juegos' 'Lanzador de GOG. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'ElectronicArts.EADesktop' 'EA app' 'Juegos' 'Lanzador de Electronic Arts. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Ubisoft.Connect' 'Ubisoft Connect' 'Juegos' 'Lanzador de Ubisoft. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'RiotGames.Valorant.LATAM' 'Valorant (Riot, LATAM)' 'Juegos' 'Instala Valorant con el cliente de Riot, regi\u00f3n Latinoam\u00e9rica. Incluye el sistema anti-trampas Vanguard.'),
    (App 'RiotGames.LeagueOfLegends.LA2' 'League of Legends (Riot, LAS)' 'Juegos' 'Instala League of Legends con el cliente de Riot, regi\u00f3n Latinoam\u00e9rica Sur (Argentina).'),
    (App 'Mojang.MinecraftLauncher' 'Minecraft Launcher' 'Juegos' 'Lanzador de Minecraft. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Microsoft.VCRedist.2015+.x64' 'Visual C++ 2015-2022 (x64)' 'Complementos y runtimes' 'Componentes que necesitan muchos juegos y programas. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'Microsoft.DotNet.DesktopRuntime.8' '.NET Desktop Runtime 8' 'Complementos y runtimes' 'Componentes .NET que necesitan muchos programas. Se instala con winget desde el sitio oficial del fabricante.'),
    (App 'EclipseAdoptium.Temurin.17.JRE' 'Java 17 (Temurin JRE)' 'Complementos y runtimes' 'Java necesario para Minecraft y otros programas. Se instala con winget desde el sitio oficial del fabricante.')
)

function Perfil($nombre, $desc, $ids) { [pscustomobject]@{ Nombre = (U $nombre); Desc = (U $desc); Ids = @($ids) } }

$PerfilesOpt = @(
    (Perfil 'Recomendado' 'Solo los cambios recomendados: apps preinstaladas, servicios, telemetr\u00eda, privacidad y limpieza.' @('Optimizar')),
    (Perfil 'PC lenta' 'Para equipos viejos o con poca RAM: recomendado + ahorro de RAM, Defender con menos CPU, sin indexaci\u00f3n, limpieza profunda y revisi\u00f3n del disco.' @('Optimizar', 'AhorroRam', 'ReducirDefender', 'DesactivarIndexacion', 'LimpiezaProfunda', 'OptimizarDisco')),
    (Perfil 'Gaming' 'Recomendado + plan de energ\u00eda M\u00e1ximo rendimiento, Defender con menos CPU, ahorro de RAM y limpieza profunda.' @('Optimizar', 'MaxRendimiento', 'ReducirDefender', 'AhorroRam', 'LimpiezaProfunda')),
    (Perfil 'Port\u00e1til' 'Recomendado + ahorro de RAM, Defender con menos CPU y revisi\u00f3n del disco. No activa M\u00e1ximo rendimiento para cuidar la bater\u00eda.' @('Optimizar', 'AhorroRam', 'ReducirDefender', 'OptimizarDisco')),
    (Perfil 'Seguridad' 'Solo endurecimiento extra: apps no deseadas, SMBv1, Autorun y asistencia remota. Despu\u00e9s conviene auditar en la pesta\u00f1a Seguridad.' @('SeguridadExtra'))
)

$PerfilesApps = @(
    (Perfil 'B\u00e1sico' 'Navegador, compresor, reproductor y lector de PDF.' @('Google.Chrome', '7zip.7zip', 'VideoLAN.VLC', 'SumatraPDF.SumatraPDF')),
    (Perfil 'Gaming' 'Lanzadores, Discord, OBS y los componentes que piden muchos juegos.' @('Valve.Steam', 'EpicGames.EpicGamesLauncher', 'Discord.Discord', 'OBSProject.OBSStudio', 'Microsoft.VCRedist.2015+.x64', 'Microsoft.DotNet.DesktopRuntime.8')),
    (Perfil 'Estudio y oficina' 'Navegador, PDF, LibreOffice, videollamadas, compresor y gestor de contrase\u00f1as.' @('Google.Chrome', 'Adobe.Acrobat.Reader.64-bit', 'TheDocumentFoundation.LibreOffice', 'Zoom.Zoom', '7zip.7zip', 'VideoLAN.VLC', 'Notepad++.Notepad++', 'Bitwarden.Bitwarden')),
    (Perfil 'Creador' 'Grabaci\u00f3n, edici\u00f3n de audio, imagen y video, y capturas de pantalla.' @('OBSProject.OBSStudio', 'Audacity.Audacity', 'GIMP.GIMP', 'HandBrake.HandBrake', 'VideoLAN.VLC', 'ShareX.ShareX')),
    (Perfil 'Soporte t\u00e9cnico' 'Diagn\u00f3stico, acceso remoto y USB booteables.' @('AnyDesk.AnyDesk', 'TeamViewer.TeamViewer', 'CrystalDewWorld.CrystalDiskInfo', 'CPUID.CPU-Z', 'TechPowerUp.GPU-Z', 'WinDirStat.WinDirStat', 'voidtools.Everything', 'Rufus.Rufus', 'Balena.Etcher', '7zip.7zip'))
)

function ProvDns($id, $nombre, $desc, $v4, $v6, $doh) { [pscustomobject]@{ Id = $id; Nombre = $nombre; Desc = (U $desc); V4 = @($v4); V6 = @($v6); Doh = $doh } }

$ProveedoresDns = @(
    (ProvDns 'adguard' 'AdGuard DNS' 'Bloquea anuncios, rastreadores y sitios de phishing o malware en todos los programas. Gratis y sin cuenta. Es la opci\u00f3n recomendada.' @('94.140.14.14', '94.140.15.15') @('2a10:50c0::ad1:ff', '2a10:50c0::ad2:ff') 'https://dns.adguard-dns.com/dns-query'),
    (ProvDns 'controld' 'Control D (Ads & Tracking)' 'Bloquea anuncios, rastreadores y malware. Gratis y sin cuenta; el servicio declara que no guarda registros de consultas.' @('76.76.2.2', '76.76.10.2') @('2606:1a40::2', '2606:1a40:1::2') 'https://freedns.controld.com/p2')
)

function RepDef($id, $texto, $desc, $boton, $aviso) { [pscustomobject]@{ Id = $id; Texto = (U $texto); Desc = (U $desc); Boton = (U $boton); Aviso = (U $aviso) } }

$CatalogoReparaciones = @(
    (RepDef 'red' 'Reparar la conexi\u00f3n de red' 'Restablece Winsock y la pila TCP/IP y vac\u00eda la cach\u00e9 DNS. Soluciona problemas de conexi\u00f3n, p\u00e1ginas que no cargan o DNS que no responde. Requiere reiniciar.' 'Reparar' 'Se restablecen Winsock y TCP/IP. Conviene guardar lo que est\u00e9s haciendo y reiniciar despu\u00e9s. \u00bfContinuar?'),
    (RepDef 'winupdate' 'Restablecer Windows Update' 'Detiene los servicios, renombra las carpetas SoftwareDistribution y catroot2 (quedan como .old) y los vuelve a iniciar. Sirve cuando las actualizaciones se traban o fallan siempre.' 'Restablecer' 'Se reinician los componentes de Windows Update. Las actualizaciones pendientes se vuelven a descargar. \u00bfContinuar?'),
    (RepDef 'tienda' 'Restablecer la Tienda de Microsoft' 'Ejecuta wsreset: limpia la cach\u00e9 de la Tienda. Sirve si no abre, no descarga o da errores raros.' 'Restablecer' 'Se abre la Tienda de Microsoft al terminar. \u00bfContinuar?'),
    (RepDef 'iconos' 'Reconstruir la cach\u00e9 de \u00edconos y miniaturas' 'Borra las cach\u00e9s de \u00edconos y miniaturas y reinicia el Explorador. Sirve si los \u00edconos se ven en blanco o equivocados.' 'Reconstruir' 'El Explorador se cierra y vuelve a abrir unos segundos (la barra de tareas parpadea). \u00bfContinuar?'),
    (RepDef 'explorador' 'Reiniciar el Explorador de Windows' 'Cierra y vuelve a abrir el Explorador (barra de tareas y men\u00fa Inicio). Sirve si se cuelga o no responde.' 'Reiniciar' 'La barra de tareas parpadea unos segundos. \u00bfContinuar?'),
    (RepDef 'spooler' 'Limpiar la cola de impresi\u00f3n' 'Detiene el servicio de impresi\u00f3n, borra los trabajos atascados y lo vuelve a iniciar.' 'Limpiar' 'Se cancelan los trabajos de impresi\u00f3n que est\u00e9n en cola. \u00bfContinuar?'),
    (RepDef 'reloj' 'Sincronizar la hora' 'Inicia el servicio de hora y sincroniza con el servidor de Windows. Sirve si el reloj se atrasa o da error de certificados.' 'Sincronizar' ''),
    (RepDef 'dispositivos' 'Dispositivos con problemas (solo lectura)' 'Lista los dispositivos y drivers que Windows marca con error. No cambia nada.' 'Ver' ''),
    (RepDef 'espacio' 'Carpetas que m\u00e1s espacio ocupan (solo lectura)' 'Calcula el tama\u00f1o de tus carpetas de usuario y de carpetas del sistema grandes, y avisa si existe Windows.old. Puede tardar unos minutos. No cambia nada.' 'Ver' '')
)

function ItemResp($id, $texto, $desc, $def) { [pscustomobject]@{ Id = $id; Texto = (U $texto); Desc = (U $desc); Default = $def } }

$ItemsRespaldo = @(
    (ItemResp 'documentos' 'Documentos' 'Carpeta Documentos de tu usuario.' $true),
    (ItemResp 'escritorio' 'Escritorio' 'Carpeta Escritorio.' $true),
    (ItemResp 'imagenes' 'Im\u00e1genes' 'Carpeta Im\u00e1genes.' $true),
    (ItemResp 'videos' 'Videos' 'Carpeta Videos (puede ser muy grande).' $false),
    (ItemResp 'musica' 'M\u00fasica' 'Carpeta M\u00fasica.' $false),
    (ItemResp 'descargas' 'Descargas' 'Carpeta Descargas.' $false),
    (ItemResp 'favoritos' 'Favoritos de los navegadores' 'Marcadores de Chrome, Edge, Brave y Firefox. No se copian contrase\u00f1as.' $true),
    (ItemResp 'wifi' 'Redes Wi-Fi guardadas' 'Exporta los perfiles Wi-Fi con sus claves en TEXTO CLARO. Guardalos en un lugar seguro.' $false),
    (ItemResp 'licencia' 'Clave de Windows (si el equipo la trae)' 'Lee la clave de Windows grabada en el equipo, si existe. Windows moderno suele usar licencia digital y no hace falta.' $false),
    (ItemResp 'programas' 'Lista de programas instalados' 'Archivo de texto con los programas instalados y, si hay winget, una lista para reinstalarlos.' $true)
)

# ---------- winget ----------
function Buscar-Winget {
    $w = Get-Command winget -ErrorAction SilentlyContinue
    if ($w) { return $w.Source }
    $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'
    if (Test-Path $alias) { return $alias }
    return $null
}

function Ejecutar-Winget($w, $params) {
    $ErrorActionPreference = 'Continue'
    & $w @params 2>&1 | ForEach-Object {
        $l = "$_".TrimEnd()
        if ($l -and $l -notmatch '^[\s\-\\|/]+$' -and $l -notmatch '[^\x20-\x7E]{2,}' -and $l -notmatch '\d+(\.\d+)?\s*(KB|MB|GB)\s*/') {
            Write-Host "    $l" -ForegroundColor DarkGray
        }
    }
    return $LASTEXITCODE
}

function Instalar-Winget {
    Titulo "winget (Administrador de paquetes de Windows)"
    $w = Buscar-Winget
    if ($w) {
        $ver = ''
        try { $ver = (& $w --version) } catch {}
        Write-Host "  winget ya esta instalado $ver" -ForegroundColor Green
        return
    }
    Write-Host "  winget no esta instalado. Intentando registrar el Instalador de aplicacion de Microsoft..." -ForegroundColor Yellow
    if ($Simular) { Write-Host "  [simulado] Registrar Microsoft.DesktopAppInstaller" -ForegroundColor DarkGray; return }
    try { Add-AppxPackage -RegisterByFamilyName -MainPackage 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe' -ErrorAction Stop }
    catch { Write-Host "  [aviso] No se pudo registrar: $($_.Exception.Message)" -ForegroundColor Yellow }
    $w = Buscar-Winget
    if ($w) { Write-Host "  [ok] winget quedo instalado." -ForegroundColor Green; return }
    Write-Host "  [error] No se pudo instalar winget automaticamente." -ForegroundColor Red
    Write-Host "  Abri Microsoft Store, busca 'Instalador de aplicacion' (App Installer), instalalo o actualizalo y reabri este programa." -ForegroundColor Yellow
    try { Start-Process 'ms-windows-store://pdp/?productid=9NBLGGH4NNS1' } catch {}
}

function Instalar-Apps($ids) {
    Titulo "Instalacion de aplicaciones (winget)"
    $w = Buscar-Winget
    if (-not $w -and -not $Simular) {
        Write-Host "  [error] winget no esta instalado. Usa primero el boton 'Instalar winget'." -ForegroundColor Red
        return
    }
    $bien = 0; $mal = 0
    foreach ($id in @($ids)) {
        $app = $CatalogoApps | Where-Object { $_.Id -eq $id } | Select-Object -First 1
        if (-not $app -and $id -match '^[A-Za-z0-9][A-Za-z0-9.+_-]{1,100}$') {
            # ID que no esta en el catalogo: se acepta si tiene forma de ID de winget
            $app = [pscustomobject]@{ Id = $id; Nombre = $id; Grupo = ''; Desc = ''; Fuente = ''; Web = '' }
        }
        if (-not $app) { Write-Host "  [aviso] ID de winget no valido, se omite: $id" -ForegroundColor Yellow; continue }
        if ($Simular) { Write-Host "  [simulado] Instalar $($app.Nombre) ($id)" -ForegroundColor DarkGray; continue }
        Write-Host "  Instalando $($app.Nombre)..." -ForegroundColor Cyan
        $params = @('install', '--id', $id, '-e', '--silent', '--accept-package-agreements', '--accept-source-agreements')
        if ($app.Fuente) { $params += @('--source', $app.Fuente) }
        $codigo = Ejecutar-Winget $w $params
        if ($codigo -eq 0) { $bien++; Write-Host "  [ok] $($app.Nombre)" -ForegroundColor Green }
        elseif ($codigo -eq -1978335189) { $bien++; Write-Host "  [ok] $($app.Nombre) (ya estaba instalado y actualizado)" -ForegroundColor Green }
        else {
            $mal++
            Write-Host "  [error] $($app.Nombre) (codigo $codigo)" -ForegroundColor Red
            if ($app.Web) { Write-Host "          Descarga manual: $($app.Web)" -ForegroundColor Yellow }
        }
    }
    if (-not $Simular) { Write-Host ("  Instaladas: {0}   Con errores: {1}" -f $bien, $mal) }
}

function Actualizar-Apps {
    Titulo "Actualizar aplicaciones (winget upgrade --all)"
    $w = Buscar-Winget
    if (-not $w) { Write-Host "  [error] winget no esta instalado." -ForegroundColor Red; return }
    if ($Simular) { Write-Host "  [simulado] winget upgrade --all" -ForegroundColor DarkGray; return }
    $codigo = Ejecutar-Winget $w @('upgrade', '--all', '--silent', '--accept-package-agreements', '--accept-source-agreements')
    if ($codigo -eq 0) { Write-Host "  [ok] Actualizacion terminada." -ForegroundColor Green }
    else { Write-Host "  [aviso] winget termino con el codigo $codigo (algunas apps pueden no haberse actualizado)." -ForegroundColor Yellow }
}

function Exportar-Apps([string]$ruta) {
    Titulo "Exportar aplicaciones instaladas (winget export)"
    $w = Buscar-Winget
    if ($Simular) { Write-Host "  [simulado] winget export -o $ruta" -ForegroundColor DarkGray; return }
    if (-not $w) { Write-Host "  [error] winget no esta instalado." -ForegroundColor Red; return }
    $codigo = Ejecutar-Winget $w @('export', '-o', $ruta, '--accept-source-agreements')
    if (Test-Path -LiteralPath $ruta) { Write-Host "  [ok] Lista guardada en: $ruta" -ForegroundColor Green }
    else { Write-Host "  [error] winget no pudo crear la lista (codigo $codigo)." -ForegroundColor Red }
}

function Importar-Apps([string]$ruta) {
    Titulo "Instalar desde una lista (winget import)"
    $w = Buscar-Winget
    if ($Simular) { Write-Host "  [simulado] winget import -i $ruta" -ForegroundColor DarkGray; return }
    if (-not $w) { Write-Host "  [error] winget no esta instalado." -ForegroundColor Red; return }
    if (-not (Test-Path -LiteralPath $ruta)) { Write-Host "  [error] No existe el archivo: $ruta" -ForegroundColor Red; return }
    $codigo = Ejecutar-Winget $w @('import', '-i', $ruta, '--accept-package-agreements', '--accept-source-agreements', '--ignore-unavailable')
    if ($codigo -eq 0) { Write-Host "  [ok] Instalacion desde la lista terminada." -ForegroundColor Green }
    else { Write-Host "  [aviso] winget termino con el codigo $codigo (algunas aplicaciones pueden no haberse instalado)." -ForegroundColor Yellow }
}

# ---------- DNS privado (bloquea anuncios y rastreadores) ----------
function Adaptadores-Dns {
    $a = @()
    try { $a = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' }) } catch {}
    return $a
}

function Soporta-Doh { return [bool](Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue) }

# Guarda el DNS original de la conexion (solo la primera vez) para poder volver con Restaurar
function Guardar-Dns($ad) {
    foreach ($e in $Estado.dns) { if ($e.Nombre -eq [string]$ad.Name) { return } }
    $v4 = @(); $v6 = @()
    try { $v4 = @((Get-DnsClientServerAddress -InterfaceAlias $ad.Name -AddressFamily IPv4).ServerAddresses) } catch {}
    try { $v6 = @((Get-DnsClientServerAddress -InterfaceAlias $ad.Name -AddressFamily IPv6).ServerAddresses) } catch {}
    $auto = $true
    try {
        $ns = (Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $ad.InterfaceGuid) -Name NameServer -ErrorAction Stop).NameServer
        if ($ns) { $auto = $false }
    } catch {}
    [void]$Estado.dns.Add([pscustomobject]@{ Nombre = [string]$ad.Name; Automatico = $auto; V4 = $v4; V6 = $v6 })
}

function Establecer-Dns($nombre, $v4, $v6) {
    Set-DnsClientServerAddress -InterfaceAlias $nombre -ServerAddresses @($v4)
    if (@($v6).Count -gt 0) {
        try { Set-DnsClientServerAddress -InterfaceAlias $nombre -ServerAddresses @($v6) }
        catch { Write-Host "  [aviso] No se pudo configurar IPv6 en '$nombre' (puede estar desactivado)." -ForegroundColor Yellow }
    }
}

function Aplicar-Dns($prov, [bool]$cifrado) {
    Titulo "DNS privado: $($prov.Nombre)"
    $ads = @(Adaptadores-Dns)
    if ($ads.Count -eq 0) { Write-Host "  [error] No se encontraron conexiones de red activas (Wi-Fi o Ethernet)." -ForegroundColor Red; return }
    foreach ($ad in $ads) {
        $nombre = [string]$ad.Name
        Hacer "DNS de '$nombre' -> $($prov.Nombre)" { Guardar-Dns $ad; Establecer-Dns $nombre $prov.V4 $prov.V6 }
    }
    if ($cifrado) {
        if (Soporta-Doh) {
            foreach ($ip in (@($prov.V4) + @($prov.V6))) {
                Hacer "DNS cifrado (DoH) para $ip" {
                    $ya = $null
                    try { $ya = Get-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction Stop } catch {}
                    if (-not $ya) {
                        Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $prov.Doh -AllowFallbackToUdp $true -AutoUpgrade $true
                        if (-not ($Estado.dohServidores -contains $ip)) { [void]$Estado.dohServidores.Add($ip) }
                    }
                }
            }
        } else {
            Write-Host "  Tu version de Windows no soporta DNS cifrado (DoH) de forma nativa (solo Windows 11). Se usa DNS normal: el bloqueo de anuncios funciona igual." -ForegroundColor Yellow
        }
    }
    Hacer "Vaciar la cache DNS" { Clear-DnsClientCache }
    Write-Host "  Listo. Usa la prueba de bloqueo o abri una pagina con muchos anuncios para comprobarlo." -ForegroundColor DarkGray
}

function Dns-Automatico {
    Titulo "DNS: volver a automatico (DHCP)"
    $ads = @(Adaptadores-Dns)
    if ($ads.Count -eq 0) { Write-Host "  [error] No se encontraron conexiones de red activas (Wi-Fi o Ethernet)." -ForegroundColor Red; return }
    foreach ($ad in $ads) {
        $nombre = [string]$ad.Name
        Hacer "DNS de '$nombre' -> automatico" { Guardar-Dns $ad; Set-DnsClientServerAddress -InterfaceAlias $nombre -ResetServerAddresses }
    }
    if ($Estado.dohServidores.Count -gt 0 -and (Soporta-Doh)) {
        foreach ($ip in @($Estado.dohServidores)) {
            Hacer "Quitar DNS cifrado de $ip" { Remove-DnsClientDohServerAddress -ServerAddress $ip }
        }
        if (-not $Simular) { $Estado.dohServidores.Clear() }
    }
    Hacer "Vaciar la cache DNS" { Clear-DnsClientCache }
}

# Consulta dominios de publicidad conocidos directamente al servidor del proveedor
function Probar-Dns($prov) {
    Titulo "Prueba de bloqueo: $($prov.Nombre)"
    $servidor = @($prov.V4)[0]
    foreach ($d in @(@('doubleclick.net', $true), @('googleadservices.com', $true), @('example.com', $false))) {
        $dominio = $d[0]; $debeBloquear = $d[1]
        $estado = ''
        try {
            $r = @(Resolve-DnsName -Name $dominio -Server $servidor -Type A -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'A' })
            $ips = @($r | ForEach-Object { $_.IPAddress })
            if ($ips.Count -eq 0 -or $ips -contains '0.0.0.0') { $estado = 'bloqueado' } else { $estado = 'resuelve (' + ($ips -join ', ') + ')' }
        } catch {
            if ([string]$_.FullyQualifiedErrorId -match 'NAME_ERROR') { $estado = 'bloqueado (NXDOMAIN)' } else { $estado = 'sin respuesta del servidor' }
        }
        if ($debeBloquear -and $estado -like 'bloqueado*') { Write-Host "  [ok] $dominio : $estado" -ForegroundColor Green }
        elseif ((-not $debeBloquear) -and $estado -like 'resuelve*') { Write-Host "  [ok] $dominio : $estado (sitio normal: debe resolver)" -ForegroundColor Green }
        else { Write-Host "  [aviso] $dominio : $estado" -ForegroundColor Yellow }
    }
}

function Texto-DnsActual {
    $lineas = @()
    foreach ($ad in @(Adaptadores-Dns)) {
        $v4 = @()
        try { $v4 = @((Get-DnsClientServerAddress -InterfaceAlias $ad.Name -AddressFamily IPv4).ServerAddresses) } catch {}
        $nombreProv = ''
        foreach ($pv in $ProveedoresDns) { if (@($v4 | Where-Object { @($pv.V4) -contains $_ }).Count -gt 0) { $nombreProv = ' (' + $pv.Nombre + ')' } }
        if ($v4.Count -eq 0) { $txt = 'sin datos' } else { $txt = ($v4 -join ', ') }
        $lineas += ('{0}: {1}{2}' -f $ad.Name, $txt, $nombreProv)
    }
    if ($lineas.Count -eq 0) { $lineas = @('No hay conexiones activas.') }
    return $lineas
}

# ---------- Reparaciones comunes e informes de solo lectura ----------
function Informe-Dispositivos {
    $mal = @()
    try { $mal = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object { $_.Status -eq 'Error' -or $_.Status -eq 'Degraded' }) }
    catch { Write-Host "  [aviso] No se pudo leer la lista de dispositivos: $($_.Exception.Message)" -ForegroundColor Yellow; return }
    if ($mal.Count -eq 0) { Write-Host "  [ok] No hay dispositivos con errores." -ForegroundColor Green; return }
    foreach ($d in $mal) {
        $nom = [string]$d.FriendlyName; if (-not $nom) { $nom = [string]$d.InstanceId }
        $cls = [string]$d.Class; if (-not $cls) { $cls = 'sin clase' }
        Write-Host ("  [aviso] {0} ({1}) - estado: {2}" -f $nom, $cls, $d.Status) -ForegroundColor Yellow
    }
    Write-Host "  Abri el Administrador de dispositivos (devmgmt.msc) para ver el codigo de error de cada uno." -ForegroundColor DarkGray
}

function Informe-Espacio {
    Write-Host "  Calculando tamanos (puede tardar unos minutos)..." -ForegroundColor DarkGray
    $carpetas = @()
    foreach ($d in @(Get-ChildItem -LiteralPath $env:USERPROFILE -Directory -Force -ErrorAction SilentlyContinue)) { $carpetas += $d.FullName }
    foreach ($x in @("$env:SystemDrive\Windows.old", "$env:windir\SoftwareDistribution", $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($x -and (Test-Path -LiteralPath $x)) { $carpetas += $x }
    }
    $res = New-Object System.Collections.ArrayList
    foreach ($c in $carpetas) {
        $bytes = 0
        try { $bytes = (Get-ChildItem -LiteralPath $c -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum } catch {}
        [void]$res.Add([pscustomobject]@{ Ruta = $c; GB = [math]::Round(([double]$bytes) / 1GB, 2) })
    }
    foreach ($r in @($res | Sort-Object GB -Descending | Select-Object -First 15)) { Write-Host ("  {0,8:N2} GB  {1}" -f $r.GB, $r.Ruta) }
    if (Test-Path -LiteralPath "$env:SystemDrive\Windows.old") {
        Write-Host "  Existe Windows.old (version anterior de Windows): se borra desde Configuracion > Sistema > Almacenamiento > Archivos temporales." -ForegroundColor Yellow
    }
}

function Ejecutar-Reparacion([string]$id) {
    $def = @($CatalogoReparaciones | Where-Object { $_.Id -eq $id }) | Select-Object -First 1
    if (-not $def) { Write-Host "  [aviso] Reparacion desconocida: $id" -ForegroundColor Yellow; return }
    Titulo "Reparar: $($def.Texto)"
    switch ($id) {
        'red' {
            Hacer "Restablecer Winsock" { & netsh.exe winsock reset | Out-Null; if ($LASTEXITCODE -ne 0) { throw "netsh devolvio $LASTEXITCODE" } }
            Hacer "Restablecer la pila TCP/IP" { & netsh.exe int ip reset | Out-Null; if ($LASTEXITCODE -ne 0) { throw "netsh devolvio $LASTEXITCODE" } }
            Hacer "Vaciar la cache DNS" { Clear-DnsClientCache }
            if (-not $Simular) { Write-Host "  Reinicia la PC para que los cambios de red terminen de aplicarse." -ForegroundColor Yellow }
        }
        'winupdate' {
            Hacer "Detener los servicios de Windows Update" { foreach ($sv in 'wuauserv', 'bits', 'cryptsvc', 'msiserver', 'usosvc') { Stop-Service -Name $sv -Force -ErrorAction SilentlyContinue }; Start-Sleep -Seconds 3 }
            Hacer "Renombrar SoftwareDistribution y catroot2 (quedan como .old)" {
                $fallos = @()
                foreach ($r in @("$env:windir\SoftwareDistribution", "$env:windir\System32\catroot2")) {
                    $viejo = $r + '.old'
                    if (Test-Path -LiteralPath $viejo) { Remove-Item -LiteralPath $viejo -Recurse -Force -ErrorAction SilentlyContinue }
                    if (Test-Path -LiteralPath $r) {
                        try { Rename-Item -LiteralPath $r -NewName (Split-Path $viejo -Leaf) -ErrorAction Stop }
                        catch {
                            # plan B: algun proceso mantiene la carpeta abierta; se vacia su contenido
                            try { Get-ChildItem -LiteralPath $r -Force -ErrorAction Stop | Remove-Item -Recurse -Force -ErrorAction Stop }
                            catch { $fallos += $r }
                        }
                    }
                }
                if ($fallos.Count -gt 0) { throw ("No se pudo renombrar ni vaciar: " + ($fallos -join ', ') + ". Reinicia la PC y repeti la reparacion.") }
            }
            Hacer "Iniciar los servicios" { foreach ($sv in 'cryptsvc', 'bits', 'msiserver', 'wuauserv') { Start-Service -Name $sv -ErrorAction SilentlyContinue } }
            if (-not $Simular) { Write-Host "  Abri Configuracion > Windows Update y busca actualizaciones de nuevo." -ForegroundColor DarkGray }
        }
        'tienda' { Hacer "Restablecer la Tienda de Microsoft (wsreset)" { Start-Process -FilePath 'wsreset.exe' -Wait -WindowStyle Hidden } }
        'iconos' {
            Hacer "Cerrar el Explorador" { Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1 }
            Hacer "Borrar las caches de iconos y miniaturas" {
                $ErrorActionPreference = 'SilentlyContinue'
                Remove-Item "$env:LOCALAPPDATA\IconCache.db" -Force
                Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Windows\Explorer" -Filter 'iconcache_*.db' -Force | Remove-Item -Force
                Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Windows\Explorer" -Filter 'thumbcache_*.db' -Force | Remove-Item -Force
            }
            Hacer "Volver a abrir el Explorador" { if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) { Start-Process -FilePath 'explorer.exe' } }
        }
        'explorador' { Hacer "Reiniciar el Explorador de Windows" { Stop-Process -Name explorer -Force } }
        'spooler' {
            Hacer "Detener la cola de impresion" { Stop-Service -Name Spooler -Force }
            Hacer "Borrar los trabajos atascados" { Get-ChildItem "$env:windir\System32\spool\PRINTERS" -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue }
            Hacer "Iniciar la cola de impresion" { Start-Service -Name Spooler }
        }
        'reloj' {
            Hacer "Iniciar el servicio de hora" { Start-Service -Name w32time -ErrorAction SilentlyContinue }
            Hacer "Sincronizar con el servidor de hora" { & w32tm.exe /resync | Out-Null; if ($LASTEXITCODE -ne 0) { throw "w32tm devolvio $LASTEXITCODE (revisa que tengas internet)" } }
        }
        'dispositivos' { Informe-Dispositivos }
        'espacio' { Informe-Espacio }
    }
}

# ---------- Respaldo antes de formatear ----------
function Carpeta-Respaldo([string]$id) {
    if ($id -eq 'documentos') { return [Environment]::GetFolderPath('MyDocuments') }
    if ($id -eq 'escritorio') { return [Environment]::GetFolderPath('Desktop') }
    if ($id -eq 'imagenes') { return [Environment]::GetFolderPath('MyPictures') }
    if ($id -eq 'videos') { return [Environment]::GetFolderPath('MyVideos') }
    if ($id -eq 'musica') { return [Environment]::GetFolderPath('MyMusic') }
    if ($id -eq 'descargas') { return (Join-Path $env:USERPROFILE 'Downloads') }
    return $null
}

function Tamano-Carpeta([string]$ruta) {
    if (-not $ruta -or -not (Test-Path -LiteralPath $ruta)) { return [double]0 }
    $b = 0
    try { $b = (Get-ChildItem -LiteralPath $ruta -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum } catch {}
    return [double]$b
}

# Archivos de marcadores: Chrome, Edge y Brave (JSON) y Firefox (places.sqlite). No se copian contrasenas.
function Archivos-Favoritos {
    $l = @()
    $bases = @(@('Chrome', "$env:LOCALAPPDATA\Google\Chrome\User Data"), @('Edge', "$env:LOCALAPPDATA\Microsoft\Edge\User Data"), @('Brave', "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"))
    foreach ($b in $bases) {
        if (Test-Path -LiteralPath $b[1]) {
            foreach ($pf in @(Get-ChildItem -LiteralPath $b[1] -Directory -ErrorAction SilentlyContinue)) {
                $f = Join-Path $pf.FullName 'Bookmarks'
                if (Test-Path -LiteralPath $f) { $l += [pscustomobject]@{ Origen = $f; Destino = ('{0}_{1}_Bookmarks.json' -f $b[0], $pf.Name) } }
            }
        }
    }
    $ff = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
    if (Test-Path -LiteralPath $ff) {
        foreach ($pf in @(Get-ChildItem -LiteralPath $ff -Directory -ErrorAction SilentlyContinue)) {
            $f = Join-Path $pf.FullName 'places.sqlite'
            if (Test-Path -LiteralPath $f) { $l += [pscustomobject]@{ Origen = $f; Destino = ('Firefox_{0}_places.sqlite' -f $pf.Name) } }
        }
    }
    return $l
}

function Respaldo-Tamanos($ids, [string]$destino = '') {
    Titulo "Respaldo: cuanto ocupa lo elegido"
    $total = [double]0
    foreach ($id in @($ids)) {
        $c = Carpeta-Respaldo $id
        if ($c) {
            $b = Tamano-Carpeta $c
            $total += $b
            Write-Host ("  {0,-12} {1,9:N2} GB   {2}" -f $id, ($b / 1GB), $c)
        } elseif ($id -eq 'favoritos') { Write-Host ("  {0,-12} {1,9} archivos de marcadores" -f $id, @(Archivos-Favoritos).Count) }
        else { Write-Host ("  {0,-12} (archivos pequenos)" -f $id) }
    }
    Write-Host ("  TOTAL aproximado: {0:N2} GB" -f ($total / 1GB)) -ForegroundColor Cyan
    if ($destino) {
        try {
            $letra = ([System.IO.Path]::GetPathRoot($destino)).TrimEnd('\').TrimEnd(':')
            $libre = (Get-PSDrive -Name $letra -ErrorAction Stop).Free
            Write-Host ("  Espacio libre en el destino: {0:N2} GB" -f ($libre / 1GB))
            if ($total -gt $libre) { Write-Host "  [aviso] No alcanza el espacio en el destino." -ForegroundColor Yellow }
        } catch {}
    }
}

function Respaldo-Copiar([string]$destinoBase, $ids) {
    Titulo "Respaldo antes de formatear"
    $ids = @($ids)
    if (-not $destinoBase) { Write-Host "  [error] Elegi una carpeta de destino." -ForegroundColor Red; return }
    if ($ids.Count -eq 0) { Write-Host "  [error] Marca al menos una cosa para copiar." -ForegroundColor Red; return }
    $raizDestino = [System.IO.Path]::GetPathRoot($destinoBase)
    if ($raizDestino -and ($raizDestino.TrimEnd('\') -ieq $env:SystemDrive)) {
        Write-Host "  [error] El destino esta en el mismo disco que Windows: si formateas, perderias el respaldo. Elegi otro disco o un pendrive." -ForegroundColor Red
        return
    }
    $total = [double]0
    foreach ($id in $ids) { $c = Carpeta-Respaldo $id; if ($c) { $total += Tamano-Carpeta $c } }
    try {
        $letra = $raizDestino.TrimEnd('\').TrimEnd(':')
        $libre = (Get-PSDrive -Name $letra -ErrorAction Stop).Free
        if ($total -gt $libre) { Write-Host ("  [error] No alcanza el espacio en el destino (hacen falta {0:N2} GB y hay {1:N2} GB)." -f ($total / 1GB), ($libre / 1GB)) -ForegroundColor Red; return }
    } catch {}
    if ($Simular) {
        foreach ($id in $ids) { Write-Host "  [simulado] Copiar: $id" -ForegroundColor DarkGray }
        Write-Host ("  [simulado] Total aproximado: {0:N2} GB hacia {1}" -f ($total / 1GB), $destinoBase) -ForegroundColor DarkGray
        return
    }
    $raiz = Join-Path $destinoBase ("Respaldo_{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmm'))
    try { New-Item -ItemType Directory -Path $raiz -Force -ErrorAction Stop | Out-Null }
    catch { Write-Host "  [error] No se pudo crear la carpeta de destino: $($_.Exception.Message)" -ForegroundColor Red; return }
    foreach ($id in $ids) {
        $c = Carpeta-Respaldo $id
        if ($c) {
            if (-not (Test-Path -LiteralPath $c)) { Write-Host "  [aviso] No existe la carpeta de $id" -ForegroundColor Yellow; continue }
            Write-Host "  Copiando $id ... (puede tardar)" -ForegroundColor Cyan
            & robocopy.exe $c (Join-Path $raiz $id) /E /XJ /R:1 /W:1 /MT:8 /NFL /NDL /NP /NJH /NJS | Out-Null
            if ($LASTEXITCODE -ge 8) { $Cuenta.error++; Write-Host "  [error] $id : robocopy devolvio $LASTEXITCODE (algunos archivos no se pudieron copiar)" -ForegroundColor Red }
            else { $Cuenta.ok++; Write-Host "  [ok] $id" -ForegroundColor Green }
        } elseif ($id -eq 'favoritos') {
            Hacer "Favoritos de los navegadores" {
                $dest = Join-Path $raiz 'favoritos'; New-Item -ItemType Directory -Path $dest -Force | Out-Null
                foreach ($a in @(Archivos-Favoritos)) { Copy-Item -LiteralPath $a.Origen -Destination (Join-Path $dest $a.Destino) -Force -ErrorAction SilentlyContinue }
            }
        } elseif ($id -eq 'wifi') {
            Hacer "Perfiles Wi-Fi (con claves en texto claro)" {
                $dest = Join-Path $raiz 'wifi'; New-Item -ItemType Directory -Path $dest -Force | Out-Null
                & netsh.exe wlan export profile key=clear folder="$dest" | Out-Null
            }
        } elseif ($id -eq 'licencia') {
            $clave = ''
            try { $clave = [string](Get-CimInstance -ClassName SoftwareLicensingService -ErrorAction Stop).OA3xOriginalProductKey } catch {}
            if ($clave) { Hacer "Clave de Windows del equipo" { Set-Content -LiteralPath (Join-Path $raiz 'clave_windows.txt') -Value $clave -Encoding UTF8 } }
            else { Write-Host "  [aviso] Este equipo no tiene una clave grabada en el firmware (Windows suele usar licencia digital: no hace falta guardarla)." -ForegroundColor Yellow }
        } elseif ($id -eq 'programas') {
            Hacer "Lista de programas instalados" {
                $lista = New-Object System.Collections.ArrayList
                foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*') {
                    foreach ($p in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)) {
                        if ($p.DisplayName) { [void]$lista.Add(("{0}`t{1}`t{2}" -f $p.DisplayName, $p.DisplayVersion, $p.Publisher)) }
                    }
                }
                Set-Content -LiteralPath (Join-Path $raiz 'programas_instalados.txt') -Value @($lista | Sort-Object -Unique) -Encoding UTF8
            }
            $w = Buscar-Winget
            if ($w) { [void](Ejecutar-Winget $w @('export', '-o', (Join-Path $raiz 'winget_aplicaciones.json'), '--accept-source-agreements')) }
        }
    }
    Write-Host "  Respaldo terminado en: $raiz" -ForegroundColor Green
    Write-Host "  Revisa que este todo antes de formatear, y no guardes el respaldo solo en esta PC." -ForegroundColor Yellow
}

# ---------- Aviso de version nueva ----------
function Version-Remota([string]$texto) {
    if ($texto -match "\`$ScriptVersion = '(\d+\.\d+\.\d+)'") { return $Matches[1] }
    return $null
}

function Comparar-Version([string]$actual, [string]$remoto) {
    try { return ([version]$remoto -gt [version]$actual) } catch { return $false }
}

# ---------- Intercambio con la ventana (JSON) ----------
function Exportar-Auditoria-Json([string]$ruta) {
    try {
        $obj = [pscustomobject]@{ Puntaje = (Calcular-Puntaje); Fecha = (Get-Date -Format 'yyyy-MM-dd HH:mm'); Hallazgos = @($Hallazgos) }
        $obj | ConvertTo-Json -Depth 6 | Set-Content -Path $ruta -Encoding UTF8
    } catch { Write-Host "  [aviso] No se pudo exportar el resultado: $($_.Exception.Message)" -ForegroundColor Yellow }
}

function Cargar-Auditoria-Json([string]$ruta) {
    if (-not $ruta -or -not (Test-Path -LiteralPath $ruta)) { return $null }
    return (Get-Content -Path $ruta -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Cargar-Hallazgos-Json([string]$ruta) {
    $j = Cargar-Auditoria-Json $ruta
    if (-not $j) { return @() }
    return @($j.Hallazgos)
}

function Aplicar-Correcciones($aplicar) {
    if (@($aplicar).Count -eq 0) { return $true }
    if (-not (Crear-PuntoRestauracion)) { return $false }
    Titulo "Aplicando correcciones de seguridad"
    foreach ($h in @($aplicar)) { Hacer "Corregir: $($h.Titulo)" { Aplicar-Correccion $h } }
    Guardar-Estado
    Write-Host "  Volve a auditar para ver el nuevo puntaje." -ForegroundColor Yellow
    return $true
}

function Recargar-Estado {
    $Estado.registro.Clear(); $Estado.servicios.Clear(); $Estado.tareas.Clear(); $Estado.firewall.Clear(); $Estado.caracteristicas.Clear(); $Estado.dns.Clear(); $Estado.dohServidores.Clear()
    $Estado.energia = $null; $Estado.defender = $null; $Estado.hibernacion = $null; $Estado.base = $null
    Cargar-Estado
}

# ---------- Auxiliares de la ventana ----------
function Gui-ColorLinea([string]$l) {
    if ($l -match '^\s*\[error\]' -or $l -match '^--- PROBLEMAS') { return 'Red' }
    if ($l -match '^\s*\[(aviso|no se pudo quitar)' -or $l -match '^--- PARA REVISAR') { return 'Yellow' }
    if ($l -match '^\s*\[ok\]' -or $l -match '^--- CORRECTO') { return 'Green' }
    if ($l -match '^===' -or $l -match '^---' -or $l -match '^>>>') { return 'Cyan' }
    if ($l -match '^\s*\[simulado\]' -or $l -match '^\s+\(sin preguntas\)') { return 'DarkGray' }
    return 'Gray'
}

function Gui-Color([string]$nombre) {
    if ($nombre -eq 'Red')      { return [System.Drawing.Color]::FromArgb(255, 105, 105) }
    if ($nombre -eq 'Yellow')   { return [System.Drawing.Color]::FromArgb(240, 200, 80) }
    if ($nombre -eq 'Green')    { return [System.Drawing.Color]::FromArgb(110, 210, 120) }
    if ($nombre -eq 'Cyan')     { return [System.Drawing.Color]::FromArgb(90, 200, 230) }
    if ($nombre -eq 'DarkGray') { return [System.Drawing.Color]::FromArgb(150, 150, 150) }
    return [System.Drawing.Color]::FromArgb(215, 215, 215)
}

function Gui-Log([string]$texto, [string]$color = '') {
    $rtb = $GUI.rtb
    if (-not $color) { $color = Gui-ColorLinea $texto }
    $rtb.SelectionStart = $rtb.TextLength
    $rtb.SelectionLength = 0
    $rtb.SelectionColor = (Gui-Color $color)
    $rtb.AppendText($texto + "`n")
    $rtb.SelectionStart = $rtb.TextLength
    $rtb.ScrollToCaret()
}

function Gui-LeerSalida([bool]$final = $false) {
    if (-not $GUI.log -or -not (Test-Path -LiteralPath $GUI.log)) { return }
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($GUI.log, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $largo = $fs.Length
        if ($largo -gt $GUI.pos) {
            [void]$fs.Seek($GUI.pos, [System.IO.SeekOrigin]::Begin)
            $bytes = New-Object 'byte[]' ($largo - $GUI.pos)
            $n = $fs.Read($bytes, 0, $bytes.Length)
            $GUI.pos = $GUI.pos + $n
            $GUI.buf = $GUI.buf + $GUI.enc.GetString($bytes, 0, $n)
        }
    } finally { if ($fs) { $fs.Close() } }
    $lineas = @($GUI.buf -split "`r?`n")
    if ($final) {
        $GUI.buf = ''
        $completas = $lineas
        if ($completas.Count -gt 0 -and $completas[$completas.Count - 1] -eq '') { $completas = @($completas | Select-Object -First ($completas.Count - 1)) }
    } else {
        $GUI.buf = [string]$lineas[$lineas.Count - 1]
        $completas = @($lineas | Select-Object -First ($lineas.Count - 1))
    }
    foreach ($l in $completas) { Gui-Log ([string]$l) }
}

# Si el script corre en memoria (irm | iex), guarda una copia local para lanzar las tareas con -File.
# Asi no se usa la linea "descargar y ejecutar" (irm + scriptblock), que Defender marca como Trojan:Win32/Commando.C!ml.
# La copia queda en ProgramData (solo la puede modificar un administrador) y se borra al cerrar la ventana.
function Obtener-ScriptLocal {
    if ($PSCommandPath) { return $PSCommandPath }
    if ($GUI.scriptLocal -and (Test-Path -LiteralPath $GUI.scriptLocal)) { return $GUI.scriptLocal }
    try {
        New-Item -ItemType Directory -Path $DirEstado -Force | Out-Null
        $ruta = Join-Path $DirEstado ('Optimizar-Windows_copia_{0}.ps1' -f $SesionId)
        $texto = [string](Invoke-RestMethod -Uri $UrlScript -ErrorAction Stop)
        if ($texto -notmatch 'ScriptVersion') { return $null }
        [System.IO.File]::WriteAllText($ruta, $texto, (New-Object System.Text.UTF8Encoding($true)))
        $GUI.scriptLocal = $ruta
        [void]$GUI.temporales.Add($ruta)
        return $ruta
    } catch { return $null }
}

# Arma la linea de comandos del proceso hijo (mismo script, con parametros y sin preguntas)
function Construir-ArgumentosHijo([string[]]$flags) {
    $archivo = Obtener-ScriptLocal
    $partes = @()
    foreach ($f in $flags) {
        if ($f.StartsWith('-')) { $partes += $f }
        elseif ($archivo) { $partes += ('"' + $f + '"') }
        else { $partes += ("'" + $f + "'") }
    }
    $resto = ($partes -join ' ')
    if ($archivo) { return "-NoProfile -ExecutionPolicy Bypass -File `"$archivo`" $resto" }
    return "-NoProfile -ExecutionPolicy Bypass -Command `"& ([scriptblock]::Create((irm '$UrlScript'))) $resto`""
}

function Gui-Ocupado([bool]$si, [string]$texto = '') {
    $GUI.ocupado = $si
    $GUI.contenido.Enabled = -not $si
    $GUI.navPanel.Enabled = -not $si
    $GUI.btnCancelar.Enabled = $si
    $GUI.progreso.Visible = $si
    $GUI.lblEstado.Text = $texto
}

function Gui-Lanzar([string[]]$flags, [string]$titulo, [scriptblock]$alTerminar = $null) {
    if ($GUI.ocupado) { return }
    $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $GUI.log = Join-Path $env:TEMP "optimizador_$id.out.txt"
    $GUI.err = Join-Path $env:TEMP "optimizador_$id.err.txt"
    [void]$GUI.temporales.Add($GUI.log); [void]$GUI.temporales.Add($GUI.err); $GUI.actividad = $true
    $GUI.pos = 0; $GUI.buf = ''
    $GUI.enc = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
    $GUI.alTerminar = $alTerminar
    $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argumentos = Construir-ArgumentosHijo $flags
    Gui-Log ''
    Gui-Log ">>> $titulo" 'Cyan'
    try {
        $p = Start-Process -FilePath $ps51 -ArgumentList $argumentos -WindowStyle Hidden -RedirectStandardOutput $GUI.log -RedirectStandardError $GUI.err -PassThru
        [void]$p.Handle
        $GUI.proc = $p
        Gui-Ocupado $true $titulo
        $GUI.timer.Start()
    } catch { Gui-Log "[error] No se pudo iniciar la tarea: $($_.Exception.Message)" 'Red' }
}

function Gui-TextoAyuda($op) {
    return ($op.Texto + "`n" + $op.Desc + "`n" + (U 'Riesgo: ') + $op.Riesgo + '   |   ' + (U 'Reversible: ') + $op.Rev)
}

function Gui-TextoHallazgo($h) {
    $t = $h.Titulo
    foreach ($d in @($h.Detalle)) { if ($d) { $t += "`n" + $d } }
    if ($h.FixId -and $h.Nivel -ne 'ok') {
        if ($h.Seguro) { $r = 'segura' } else { $r = (U 'con efecto secundario: elegila a mano') }
        $t += "`n" + (U 'Correcci\u00f3n disponible: ') + $h.FixDesc + " [$r]"
    }
    return $t
}

function Gui-NivelTexto([string]$n) {
    if ($n -eq 'problema') { return 'PROBLEMA' }
    if ($n -eq 'revisar')  { return 'Revisar' }
    if ($n -eq 'ok')       { return 'Correcto' }
    if ($n -eq 'info')     { return 'Info' }
    return 'No aplica'
}

# ---------- Tema claro/oscuro automatico, colores y utilidades nativas ----------
$CodigoNativo = @'
using System;
using System.Runtime.InteropServices;
public static class TemaNativo {
    [DllImport("dwmapi.dll")] public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int valor, int tam);
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)] public static extern int SetWindowTheme(IntPtr hwnd, string subApp, string subIdList);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("uxtheme.dll", EntryPoint = "#135")] public static extern int SetPreferredAppMode(int modo);
    [DllImport("uxtheme.dll", EntryPoint = "#136")] public static extern void FlushMenuThemes();
}
'@

function Gui-Nativo {
    if ('TemaNativo' -as [type]) { return $true }
    try { Add-Type -TypeDefinition $CodigoNativo -ErrorAction Stop; return $true } catch { return $false }
}

function Gui-Rgb([int]$r, [int]$g, [int]$b) { return [System.Drawing.Color]::FromArgb($r, $g, $b) }

function Gui-Mezcla($a, $b, [double]$p) {
    return (Gui-Rgb ([int]($a.R * (1 - $p) + $b.R * $p)) ([int]($a.G * (1 - $p) + $b.G * $p)) ([int]($a.B * (1 - $p) + $b.B * $p)))
}

function Gui-TemaOscuro {
    try { return ((Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -ErrorAction Stop).AppsUseLightTheme -eq 0) }
    catch { return $false }
}

# Color de acento de Windows (si es muy claro u oscuro, se usa el azul clasico)
function Gui-ColorAcento {
    try {
        $v = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\DWM' -ErrorAction Stop).ColorizationColor
        $u = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$v), 0)
        $r = [int](($u -shr 16) -band 255); $g = [int](($u -shr 8) -band 255); $b = [int]($u -band 255)
        $lum = 0.299 * $r + 0.587 * $g + 0.114 * $b
        if ($lum -lt 45 -or $lum -gt 200) { return @(0, 120, 212) }
        return @($r, $g, $b)
    } catch { return @(0, 120, 212) }
}

function Gui-Paleta([bool]$oscuro) {
    $ac = Gui-ColorAcento
    $acento = Gui-Rgb $ac[0] $ac[1] $ac[2]
    $lum = 0.299 * $ac[0] + 0.587 * $ac[1] + 0.114 * $ac[2]
    if ($lum -gt 150) { $sobre = Gui-Rgb 20 20 20 } else { $sobre = Gui-Rgb 255 255 255 }
    if ($oscuro) { $acT = Gui-Mezcla $acento (Gui-Rgb 255 255 255) 0.45 } else { $acT = Gui-Mezcla $acento (Gui-Rgb 0 0 0) 0.2 }
    if ($oscuro) {
        return @{ oscuro = $true; fondo = (Gui-Rgb 32 32 32); nav = (Gui-Rgb 24 24 24); superficie = (Gui-Rgb 43 43 43); superficie2 = (Gui-Rgb 56 56 56)
                  borde = (Gui-Rgb 74 74 74); texto = (Gui-Rgb 240 240 240); tenue = (Gui-Rgb 165 165 165); acento = $acento; sobreAcento = $sobre; acentoTexto = $acT
                  ok = (Gui-Rgb 108 203 95); revisar = (Gui-Rgb 252 190 70); problema = (Gui-Rgb 255 105 100); info = (Gui-Rgb 96 175 255); na = (Gui-Rgb 140 140 140) }
    }
    return @{ oscuro = $false; fondo = (Gui-Rgb 243 243 243); nav = (Gui-Rgb 232 232 232); superficie = (Gui-Rgb 255 255 255); superficie2 = (Gui-Rgb 249 249 249)
              borde = (Gui-Rgb 208 208 208); texto = (Gui-Rgb 27 27 27); tenue = (Gui-Rgb 100 100 100); acento = $acento; sobreAcento = $sobre; acentoTexto = $acT
              ok = (Gui-Rgb 16 124 16); revisar = (Gui-Rgb 157 93 0); problema = (Gui-Rgb 196 43 28); info = (Gui-Rgb 0 95 184); na = (Gui-Rgb 120 120 120) }
}

function Gui-ColorNivel([string]$nivel) {
    $t = $GUI.tema
    if ($nivel -eq 'problema') { return $t.problema }
    if ($nivel -eq 'revisar') { return $t.revisar }
    if ($nivel -eq 'ok') { return $t.ok }
    if ($nivel -eq 'info') { return $t.info }
    return $t.na
}

function Gui-TemaNativoControl($c) {
    if (-not $GUI.nativo) { return }
    try {
        if ($GUI.tema.oscuro) { [void][TemaNativo]::SetWindowTheme($c.Handle, 'DarkMode_Explorer', $null) }
        else { [void][TemaNativo]::SetWindowTheme($c.Handle, 'Explorer', $null) }
    } catch {}
}

function Gui-BarraTitulo($f, [bool]$oscuro) {
    if (-not $GUI.nativo) { return }
    try {
        $v = 0; if ($oscuro) { $v = 1 }
        [void][TemaNativo]::DwmSetWindowAttribute($f.Handle, 20, [ref]$v, 4)
        [void][TemaNativo]::DwmSetWindowAttribute($f.Handle, 19, [ref]$v, 4)
    } catch {}
}

# Aplica la paleta a un control y a todos sus hijos. El rol sale de Tag (texto): tarjeta, nav, primario, tenue, estado:xxx, riesgo:xxx, registro...
function Gui-Tintar($c) {
    $t = $GUI.tema
    $tipo = $c.GetType().Name
    $rol = ''
    if ($c.Tag -is [string]) { $rol = [string]$c.Tag }
    if ($rol -eq 'registro') { Gui-TemaNativoControl $c; return }
    if ($tipo -eq 'Form') {
        $c.BackColor = $t.fondo; $c.ForeColor = $t.texto
    } elseif ($tipo -eq 'Button') {
        $c.FlatStyle = 'Flat'; $c.UseVisualStyleBackColor = $false; $c.Cursor = [System.Windows.Forms.Cursors]::Hand
        if ($rol -eq 'nav') {
            $c.FlatAppearance.BorderSize = 0; $c.FlatAppearance.MouseOverBackColor = $t.superficie2
        } elseif ($rol -eq 'primario') {
            $c.BackColor = $t.acento; $c.ForeColor = $t.sobreAcento; $c.FlatAppearance.BorderSize = 0
            $c.FlatAppearance.MouseOverBackColor = (Gui-Mezcla $t.acento (Gui-Rgb 255 255 255) 0.15)
            $c.FlatAppearance.MouseDownBackColor = (Gui-Mezcla $t.acento (Gui-Rgb 0 0 0) 0.15)
        } else {
            $c.BackColor = $t.superficie2; $c.ForeColor = $t.texto; $c.FlatAppearance.BorderSize = 1; $c.FlatAppearance.BorderColor = $t.borde
            $c.FlatAppearance.MouseOverBackColor = $t.borde
            $c.FlatAppearance.MouseDownBackColor = $t.borde
        }
    } elseif ($tipo -eq 'Label') {
        $c.BackColor = [System.Drawing.Color]::Transparent
        if ($rol -eq 'tenue') { $c.ForeColor = $t.tenue }
        elseif ($rol -eq 'acento') { $c.ForeColor = $t.acentoTexto }
        elseif ($rol -like 'estado:*') { $c.ForeColor = (Gui-ColorNivel ($rol.Substring(7))) }
        elseif ($rol -eq 'riesgo:bajo') { $c.ForeColor = $t.ok }
        elseif ($rol -eq 'riesgo:efectos') { $c.ForeColor = $t.revisar }
        elseif ($rol -eq 'aviso') { $c.ForeColor = $t.revisar }
        else { $c.ForeColor = $t.texto }
    } elseif ($tipo -in 'CheckBox', 'RadioButton') {
        $c.BackColor = [System.Drawing.Color]::Transparent
        $c.ForeColor = $t.texto
        if ($c.Tag -and $c.Tag.PSObject.Properties['Riesgo'] -and ([string]$c.Tag.Riesgo) -like 'Con*') { $c.ForeColor = $t.revisar }
    } elseif ($tipo -eq 'ListView') {
        $c.BackColor = $t.superficie; $c.ForeColor = $t.texto; $c.BorderStyle = 'FixedSingle'
        if (-not $c.OwnerDraw) {
            # el encabezado de las listas no sigue el tema oscuro: se dibuja a mano (las filas usan el dibujo normal)
            $c.OwnerDraw = $true
            $c.Add_DrawColumnHeader({ param($s, $e) Gui-DibujarEncabezado $s $e })
            $c.Add_DrawItem({ param($s, $e) $e.DrawDefault = $true })
            $c.Add_DrawSubItem({ param($s, $e) $e.DrawDefault = $true })
        }
        Gui-TemaNativoControl $c
    } elseif ($tipo -eq 'TextBox') {
        $c.BackColor = $t.superficie; $c.ForeColor = $t.texto; $c.BorderStyle = 'FixedSingle'
        Gui-TemaNativoControl $c
    } elseif ($tipo -eq 'SplitContainer') {
        $c.BackColor = $t.borde
    } elseif ($tipo -in 'Panel', 'FlowLayoutPanel', 'TableLayoutPanel', 'SplitterPanel') {
        if ($rol -eq 'tarjeta') { $c.BackColor = $t.superficie }
        elseif ($rol -eq 'nav') { $c.BackColor = $t.nav }
        else { $c.BackColor = $t.fondo }
        $c.ForeColor = $t.texto
        if ($c.AutoScroll) { Gui-TemaNativoControl $c }
        $c.Invalidate()
    }
    foreach ($h in @($c.Controls)) { Gui-Tintar $h }
}

function Gui-DibujarEncabezado($lista, $e) {
    $t = $GUI.tema
    $pincel = New-Object System.Drawing.SolidBrush($t.superficie2)
    $e.Graphics.FillRectangle($pincel, $e.Bounds)
    $pincel.Dispose()
    $lapiz = New-Object System.Drawing.Pen($t.borde)
    $e.Graphics.DrawLine($lapiz, $e.Bounds.Left, ($e.Bounds.Bottom - 1), $e.Bounds.Right, ($e.Bounds.Bottom - 1))
    $e.Graphics.DrawLine($lapiz, ($e.Bounds.Right - 1), $e.Bounds.Top, ($e.Bounds.Right - 1), $e.Bounds.Bottom)
    $lapiz.Dispose()
    $area = New-Object System.Drawing.Rectangle(($e.Bounds.Left + 6), $e.Bounds.Top, [math]::Max(1, ($e.Bounds.Width - 10)), $e.Bounds.Height)
    $fl = [System.Windows.Forms.TextFormatFlags]::VerticalCenter -bor [System.Windows.Forms.TextFormatFlags]::Left -bor [System.Windows.Forms.TextFormatFlags]::EndEllipsis
    [System.Windows.Forms.TextRenderer]::DrawText($e.Graphics, [string]$e.Header.Text, $lista.Font, $area, $t.texto, $fl)
}

function Gui-EstiloNav {
    $t = $GUI.tema
    foreach ($k in $GUI.nav.Keys) {
        $b = $GUI.nav[$k]
        if ($k -eq $GUI.actual) { $b.BackColor = $t.superficie2; $b.ForeColor = $t.acentoTexto; $b.Font = $GUI.fuenteNeg }
        else { $b.BackColor = $t.nav; $b.ForeColor = $t.texto; $b.Font = $GUI.fuente }
    }
}

function Gui-IrA([string]$clave) {
    foreach ($k in $GUI.paginas.Keys) { $GUI.paginas[$k].Visible = ($k -eq $clave) }
    $GUI.actual = $clave
    # si la ventana es baja, la pagina se desplaza en vez de recortar botones
    try { $GUI.pag.AutoScrollMinSize = New-Object System.Drawing.Size(0, [int]([int]$GUI.alturaMin[$clave] * [double]$GUI.escala)) } catch {}
    Gui-EstiloNav
}

function Gui-RecolorearListas {
    $t = $GUI.tema
    foreach ($it in $GUI.lvSeg.Items) { if ($it.Tag) { $it.ForeColor = (Gui-ColorNivel ([string]$it.Tag.Nivel)) } }
    foreach ($it in $GUI.lvIni.Items) {
        if ($it.Tag -and ([string]$it.Tag.Nombre) -match 'SecurityHealth|Windows Defender|WindowsDefender') { $it.ForeColor = $t.na } else { $it.ForeColor = $t.texto }
    }
}

function Gui-AplicarTodo {
    $oscuro = Gui-TemaOscuro
    $GUI.oscuro = $oscuro
    $GUI.tema = Gui-Paleta $oscuro
    Gui-Tintar $GUI.form
    Gui-EstiloNav
    Gui-BarraTitulo $GUI.form $oscuro
    Gui-RecolorearListas
    $GUI.form.Invalidate($true)
}

# ---------- Constructores de controles ----------
function Gui-Boton([string]$texto, [string]$rol = '') {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $texto; $b.Tag = $rol; $b.AutoSize = $true
    $b.MinimumSize = New-Object System.Drawing.Size(100, 34)
    $b.Padding = New-Object System.Windows.Forms.Padding(10, 2, 10, 2)
    $b.Margin = New-Object System.Windows.Forms.Padding(0, 4, 8, 4)
    return $b
}

function Gui-Etiqueta([string]$texto, [string]$rol = '', [int]$ancho = 0) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $texto; $l.Tag = $rol; $l.AutoSize = $true
    if ($ancho -gt 0) { $l.MaximumSize = New-Object System.Drawing.Size($ancho, 0) }
    return $l
}

# Tarjeta: panel con borde fino del tema. Columnas: la primera ocupa el ancho disponible.
function Gui-Tarjeta([int]$columnas = 1) {
    $p = New-Object System.Windows.Forms.TableLayoutPanel
    $p.Tag = 'tarjeta'; $p.ColumnCount = $columnas; $p.AutoSize = $true; $p.AutoSizeMode = 'GrowAndShrink'; $p.Dock = 'Fill'
    $p.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 10)
    $p.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    [void]$p.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    for ($i = 1; $i -lt $columnas; $i++) { [void]$p.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::AutoSize)) }
    $p.Add_Paint({
        param($s, $e)
        $pen = New-Object System.Drawing.Pen($GUI.tema.borde)
        $e.Graphics.DrawRectangle($pen, 0, 0, $s.Width - 1, $s.Height - 1)
        $pen.Dispose()
    })
    return $p
}

# Tarjeta pequena con un numero (puntaje, RAM, etc.). La linea "Sub" solo se ve si tiene texto.
function Gui-Stat([string]$titulo, [string]$rolValor) {
    $p = New-Object System.Windows.Forms.FlowLayoutPanel
    $p.Tag = 'tarjeta'; $p.FlowDirection = 'TopDown'; $p.WrapContents = $false; $p.AutoSize = $true; $p.AutoSizeMode = 'GrowAndShrink'
    $p.Padding = New-Object System.Windows.Forms.Padding(12, 6, 16, 6); $p.Margin = New-Object System.Windows.Forms.Padding(0, 0, 10, 8)
    $p.MinimumSize = New-Object System.Drawing.Size(130, 0)
    $p.Add_Paint({
        param($s, $e)
        $pen = New-Object System.Drawing.Pen($GUI.tema.borde)
        $e.Graphics.DrawRectangle($pen, 0, 0, $s.Width - 1, $s.Height - 1)
        $pen.Dispose()
    })
    $v = Gui-Etiqueta '-' $rolValor
    $v.Font = $GUI.fuenteStat; $v.Margin = New-Object System.Windows.Forms.Padding(0)
    $c = Gui-Etiqueta $titulo 'tenue'; $c.Margin = New-Object System.Windows.Forms.Padding(0)
    $sb = Gui-Etiqueta '' 'tenue'; $sb.Margin = New-Object System.Windows.Forms.Padding(0); $sb.Visible = $false
    $p.Controls.Add($v); $p.Controls.Add($c); $p.Controls.Add($sb)
    return [pscustomobject]@{ Panel = $p; Valor = $v; Sub = $sb }
}

function Gui-StatSub($st, [string]$texto) {
    $st.Sub.Text = $texto
    $st.Sub.Visible = ($texto -ne '')
}

# Ajusta el ancho de las columnas de una lista: las de ancho fijo y una (la de ancho 0) que ocupa el resto
function Gui-AjustarColumnas($lv, $fijos) {
    try {
        $esc = [double]$GUI.escala
        $ancho = $lv.ClientSize.Width
        $suma = 0; $flex = -1
        for ($i = 0; $i -lt @($fijos).Count; $i++) { if ($fijos[$i] -gt 0) { $suma += [int]($fijos[$i] * $esc) } else { $flex = $i } }
        for ($i = 0; $i -lt @($fijos).Count; $i++) {
            if ($fijos[$i] -gt 0) { $lv.Columns[$i].Width = [int]($fijos[$i] * $esc) }
            elseif ($i -eq $flex) { $lv.Columns[$i].Width = [math]::Max(120, $ancho - $suma - 4) }
        }
    } catch {}
}

# ---------- Ayudas: abrir la herramienta de Windows adecuada (no cambia nada) ----------
function Gui-Ayudas($h) {
    $a = New-Object System.Collections.ArrayList
    $t = [string]$h.Titulo
    $agregar = {
        param($texto, $clave)
        $ya = $false
        foreach ($x in $a) { if ($x[1] -eq $clave) { $ya = $true } }
        if (-not $ya) { [void]$a.Add(@($texto, $clave)) }
    }
    if ($t -match 'exclusion|Tamper|SmartScreen|antivirus|Defender|Firmas|PUA') { & $agregar 'Abrir Seguridad de Windows' 'seguridadwindows' }
    if ($t -match 'regla\(s\) de entrada|Firewall') { & $agregar 'Abrir reglas del firewall' 'wf' }
    if ($t -match 'hosts') { & $agregar 'Abrir hosts en el Bloc de notas' 'hosts' }
    if ($t -match 'de inicio sin firma|Programas de inicio') { & $agregar 'Ir a Programas de inicio' 'inicio' }
    if ($t -match 'tarea') { & $agregar 'Abrir Programador de tareas' 'taskschd' }
    if ($t -match 'servicio') { & $agregar 'Abrir Servicios' 'services' }
    if ($t -match 'Windows Update|actualizacion|Actualizaciones|reinicio|ESU|parches') { & $agregar 'Abrir Windows Update' 'windowsupdate' }
    if ($t -match 'Escritorio remoto') { & $agregar 'Abrir Escritorio remoto' 'rdp' }
    if ($t -match 'proxy') { & $agregar 'Abrir ajustes de proxy' 'proxy' }
    if ($t -match 'DNS') { & $agregar 'Abrir conexiones de red' 'dns' }
    if ($t -match 'BitLocker|sin cifrar') { & $agregar 'Abrir BitLocker' 'bitlocker' }
    if ($t -match 'carpeta') { & $agregar 'Abrir carpetas compartidas' 'compartidas' }
    if ($t -match 'Inicio automatico|contrasena|Administrador|administradores|Invitado') { & $agregar 'Abrir cuentas de usuario' 'usuarios' }
    return @($a | Select-Object -First 3)
}

function Gui-AbrirHerramienta([string]$clave) {
    try {
        if ($clave -eq 'seguridadwindows') { Start-Process 'windowsdefender:' }
        elseif ($clave -eq 'wf') { Start-Process 'wf.msc' }
        elseif ($clave -eq 'hosts') { Start-Process 'notepad.exe' -ArgumentList ('"' + $env:SystemRoot + '\System32\drivers\etc\hosts"') }
        elseif ($clave -eq 'inicio') { Gui-IrA 'inicio' }
        elseif ($clave -eq 'taskschd') { Start-Process 'taskschd.msc' }
        elseif ($clave -eq 'services') { Start-Process 'services.msc' }
        elseif ($clave -eq 'windowsupdate') { Start-Process 'ms-settings:windowsupdate' }
        elseif ($clave -eq 'rdp') { Start-Process 'SystemPropertiesRemote.exe' }
        elseif ($clave -eq 'proxy') { Start-Process 'ms-settings:network-proxy' }
        elseif ($clave -eq 'dns') { Start-Process 'ncpa.cpl' }
        elseif ($clave -eq 'bitlocker') { Start-Process 'control.exe' -ArgumentList '/name Microsoft.BitLockerDriveEncryption' }
        elseif ($clave -eq 'compartidas') { Start-Process 'fsmgmt.msc' }
        elseif ($clave -eq 'usuarios') { Start-Process 'netplwiz.exe' }
    } catch { Gui-Log ("[aviso] No se pudo abrir la herramienta: " + $_.Exception.Message) 'Yellow' }
}

# Muestra el hallazgo elegido en el panel de detalle, con botones que abren la herramienta correspondiente
function Gui-MostrarDetalle($h) {
    $GUI.detTexto.Text = (Gui-TextoHallazgo $h)
    $GUI.detBotones.Controls.Clear()
    foreach ($a in @(Gui-Ayudas $h)) {
        $b = Gui-Boton ([string]$a[0]) ''
        $b.Tag = [string]$a[1]
        $b.Add_Click({ param($s, $e) Gui-AbrirHerramienta ([string]$s.Tag) })
        $GUI.detBotones.Controls.Add($b)
        Gui-Tintar $b
        $b.Tag = [string]$a[1]
    }
}

# Ventana de detalle completo (doble clic en un hallazgo)
function Gui-DialogoHallazgo($h) {
    $d = New-Object System.Windows.Forms.Form
    $d.Text = ([string]$h.Titulo); $d.Size = New-Object System.Drawing.Size(680, 460); $d.StartPosition = 'CenterParent'
    $d.FormBorderStyle = 'FixedDialog'; $d.MaximizeBox = $false; $d.MinimizeBox = $false; $d.ShowInTaskbar = $false; $d.Font = $GUI.fuente
    $lay = New-Object System.Windows.Forms.TableLayoutPanel
    $lay.Dock = 'Fill'; $lay.ColumnCount = 1; $lay.RowCount = 2; $lay.Padding = New-Object System.Windows.Forms.Padding(12)
    [void]$lay.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$lay.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$lay.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    $tb = New-Object System.Windows.Forms.TextBox
    $tb.Multiline = $true; $tb.ReadOnly = $true; $tb.ScrollBars = 'Vertical'; $tb.Dock = 'Fill'; $tb.Font = New-Object System.Drawing.Font('Segoe UI', 10.5)
    $tb.Text = ((Gui-TextoHallazgo $h) -replace "`n", "`r`n")
    $lay.Controls.Add($tb, 0, 0)
    $fb = New-Object System.Windows.Forms.FlowLayoutPanel
    $fb.AutoSize = $true; $fb.Dock = 'Fill'
    foreach ($a in @(Gui-Ayudas $h)) {
        $b = Gui-Boton ([string]$a[0]) ''
        $b.Tag = [string]$a[1]
        $b.Add_Click({ param($s, $e) Gui-AbrirHerramienta ([string]$s.Tag) })
        $fb.Controls.Add($b)
    }
    $cerrar = Gui-Boton 'Cerrar' 'primario'
    $cerrar.Add_Click({ param($s, $e) $s.FindForm().Close() })
    $fb.Controls.Add($cerrar)
    $lay.Controls.Add($fb, 0, 1)
    $d.Controls.Add($lay)
    Gui-Tintar $d
    foreach ($ctrl in @($fb.Controls)) { if ($ctrl.Text -ne 'Cerrar') { $ctrl.Tag = $ctrl.Tag } }
    $d.Add_Shown({ param($s, $e) Gui-BarraTitulo $s $GUI.oscuro })
    [void]$d.ShowDialog($GUI.form)
}

function Gui-CargarAuditoria {
    $j = Cargar-Auditoria-Json $GUI.jsonAud
    $GUI.lvSeg.Items.Clear()
    if (-not $j) { $GUI.detTexto.Text = (U 'No se pudo leer el resultado de la auditor\u00eda.'); return }
    $lista = @($j.Hallazgos)
    foreach ($nivel in 'problema', 'revisar', 'info', 'ok', 'na') {
        foreach ($h in @($lista | Where-Object { $_.Nivel -eq $nivel })) {
            $it = New-Object System.Windows.Forms.ListViewItem((Gui-NivelTexto $nivel))
            [void]$it.SubItems.Add([string]$h.Titulo)
            if ($h.FixId -and $nivel -ne 'ok') { [void]$it.SubItems.Add([string]$h.FixDesc) }
            elseif ($nivel -eq 'problema' -or $nivel -eq 'revisar' -or $nivel -eq 'info') { [void]$it.SubItems.Add((U 'Revisi\u00f3n manual')) }
            else { [void]$it.SubItems.Add('') }
            $it.Tag = $h
            $it.ForeColor = (Gui-ColorNivel $nivel)
            [void]$GUI.lvSeg.Items.Add($it)
        }
    }
    $c = @{ problema = 0; revisar = 0; ok = 0 }
    foreach ($h in $lista) { if ($c.ContainsKey([string]$h.Nivel)) { $c[[string]$h.Nivel]++ } }
    $GUI.stPuntaje.Valor.Text = ([string]$j.Puntaje + '/100')
    $GUI.stProblemas.Valor.Text = [string]$c.problema
    $GUI.stRevisar.Valor.Text = [string]$c.revisar
    $GUI.stCorrectos.Valor.Text = [string]$c.ok
    $GUI.detTexto.Text = (U 'Seleccion\u00e1 un hallazgo para ver el detalle (doble clic para abrirlo en una ventana). Marc\u00e1 las correcciones que quieras aplicar.')
    $GUI.detBotones.Controls.Clear()
}

function Gui-GuardarRegistro {
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Title = (U 'Guardar registro de la sesi\u00f3n')
    $dlg.Filter = 'Texto (*.txt)|*.txt'
    $dlg.InitialDirectory = (Ruta-Escritorio)
    $dlg.FileName = ('optimizador_registro_{0}.txt' -f (Get-Date -Format 'yyyyMMdd_HHmm'))
    $dlg.OverwritePrompt = $true
    if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return $false }
    try {
        Escribir-Registro $dlg.FileName $GUI.rtb.Text @($GUI.informes)
        return $true
    } catch {
        [void][System.Windows.Forms.MessageBox]::Show(((U 'No se pudo guardar el registro: ') + $_.Exception.Message), 'Optimizador', 'OK', 'Error')
        return $false
    }
}

function Gui-ActualizarWinget {
    $w = Buscar-Winget
    if ($w) {
        $GUI.lblWinget.Text = (U 'winget est\u00e1 instalado: se pueden instalar aplicaciones.')
        $GUI.lblWinget.Tag = 'estado:ok'
        $GUI.btnWinget.Enabled = $false
        $GUI.btnWinget.Visible = $false
    } else {
        $GUI.lblWinget.Text = (U 'winget NO est\u00e1 instalado en esta PC. Instalalo antes de instalar aplicaciones.')
        $GUI.lblWinget.Tag = 'aviso'
        $GUI.btnWinget.Enabled = $true
        $GUI.btnWinget.Visible = $true
    }
    Gui-Tintar $GUI.lblWinget
}

function Gui-CargarInicio {
    $GUI.cargando = $true
    $GUI.lvIni.Items.Clear()
    foreach ($i in @(Obtener-Inicio)) {
        $it = New-Object System.Windows.Forms.ListViewItem([string]$i.Nombre)
        [void]$it.SubItems.Add([string]$i.Origen)
        [void]$it.SubItems.Add([string]$i.Comando)
        $it.Tag = $i
        $it.Checked = (-not $i.Desactivado)
        [void]$GUI.lvIni.Items.Add($it)
    }
    $GUI.cargando = $false
    Gui-RecolorearListas
}

function Gui-Informe {
    $GUI.form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        Recargar-Estado
        $act = Medir
        $ref = $Estado.base
        $sub = { param($antes, $u) if ($null -eq $antes) { return '' } else { return ((U 'antes: ') + $antes + ' ' + $u) } }
        $GUI.stRam.Valor.Text = ([string]$act.RamUsadaGB + ' GB'); Gui-StatSub $GUI.stRam (& $sub (Prop $ref 'RamUsadaGB') 'GB')
        $GUI.stProc.Valor.Text = [string]$act.Procesos; Gui-StatSub $GUI.stProc (& $sub (Prop $ref 'Procesos') '')
        if ($null -eq $act.ArranqueSeg) { $GUI.stArr.Valor.Text = 'n/d' } else { $GUI.stArr.Valor.Text = ([string]$act.ArranqueSeg + ' s') }
        Gui-StatSub $GUI.stArr (& $sub (Prop $ref 'ArranqueSeg') 's')
        $GUI.stLibre.Valor.Text = ([string]$act.LibreGB + ' GB'); Gui-StatSub $GUI.stLibre (& $sub (Prop $ref 'LibreGB') 'GB')
        if ($ref) { $GUI.lblRef.Text = ((U 'Comparado con la primera optimizaci\u00f3n (') + $ref.Fecha + ')') }
        else { $GUI.lblRef.Text = (U 'Todav\u00eda no hay una optimizaci\u00f3n guardada para comparar.') }
        $GUI.lvRam.Items.Clear()
        $top = Get-Process | Group-Object Name | ForEach-Object {
            [pscustomobject]@{ Nombre = $_.Name; Cant = $_.Count; MB = [int](($_.Group | Measure-Object WorkingSet64 -Sum).Sum / 1MB) }
        } | Sort-Object MB -Descending | Select-Object -First 15
        foreach ($t in $top) {
            $it = New-Object System.Windows.Forms.ListViewItem([string]$t.Nombre)
            [void]$it.SubItems.Add([string]$t.Cant)
            [void]$it.SubItems.Add([string]$t.MB)
            [void]$GUI.lvRam.Items.Add($it)
        }
    } catch { Gui-Log ("[error] Informe: " + $_.Exception.Message) 'Red' }
    finally { $GUI.form.Cursor = [System.Windows.Forms.Cursors]::Default }
}

# ---------- Avisos previos a las tareas largas ----------
function Prechequeo-Equipo {
    $av = @()
    try {
        $b = @(Get-CimInstance Win32_Battery -ErrorAction Stop) | Select-Object -First 1
        if ($b -and $b.BatteryStatus -eq 1 -and $b.EstimatedChargeRemaining -lt 40) {
            $av += ((U 'Est\u00e1s con bater\u00eda al {0}% y sin cargador: conectalo antes de una tarea larga.') -f $b.EstimatedChargeRemaining)
        }
    } catch {}
    try {
        $libre = (Get-PSDrive -Name $unidad).Free / 1GB
        if ($libre -lt 5) { $av += ((U 'Queda poco espacio libre en el disco ({0:N1} GB).') -f $libre) }
    } catch {}
    $pend = $false
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pend = $true }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pend = $true }
    if ($pend) { $av += (U 'Hay un reinicio de Windows pendiente: conviene reiniciar antes de seguir.') }
    return $av
}

function Gui-ConfirmarPrechequeo {
    $av = @(Prechequeo-Equipo)
    if ($av.Count -eq 0) { return $true }
    $m = (U 'Antes de empezar:\n\n') + (($av | ForEach-Object { '- ' + $_ }) -join "`n") + (U '\n\n\u00bfContinuar igual?')
    return ([System.Windows.Forms.MessageBox]::Show($m, (U 'Avisos'), 'YesNo', 'Warning') -eq 'Yes')
}

# ---------- Diagnostico para pegar en un mensaje cuando algo falla ----------
function Texto-Diagnostico($lineasRegistro = @()) {
    $l = New-Object System.Collections.ArrayList
    [void]$l.Add('OPTIMIZADOR DE WINDOWS - DIAGNOSTICO')
    [void]$l.Add("Version del script: $ScriptVersion")
    [void]$l.Add("Fecha: $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
    $edicion = ''
    try { $edicion = [string](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).ProductName } catch {}
    [void]$l.Add("Windows: $nombreSO $($equipo.Version) (build $($ver.Build)) $edicion")
    [void]$l.Add("PowerShell: $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))")
    [void]$l.Add("Equipo: $($equipo.CPU) | $($equipo.RamGB) GB RAM | disco $tipoDisco | portatil: $($equipo.Portatil)")
    $wv = 'no instalado'
    $w = Buscar-Winget
    if ($w) { try { $wv = ([string](& $w --version)).Trim() } catch { $wv = 'instalado (version desconocida)' } }
    [void]$l.Add("winget: $wv")
    try { foreach ($x in @(Texto-DnsActual)) { [void]$l.Add("DNS: $x") } } catch {}
    if ($GUI.tema) {
        if ($GUI.oscuro) { $tema = 'oscuro' } else { $tema = 'claro' }
        [void]$l.Add("Ventana: tema $tema | escala DPI $($GUI.escala)")
    }
    if ($PSCommandPath) { [void]$l.Add("Origen: archivo $PSCommandPath") } else { [void]$l.Add('Origen: descargado del gist (irm)') }
    [void]$l.Add("Cambios guardados para Restaurar: registro $($Estado.registro.Count), servicios $($Estado.servicios.Count), tareas $($Estado.tareas.Count), firewall $($Estado.firewall.Count)")
    $rec = @($lineasRegistro | Where-Object { $_ })
    if ($rec.Count -gt 0) {
        [void]$l.Add(''); [void]$l.Add('Ultimos avisos y errores del registro:')
        foreach ($x in $rec) { [void]$l.Add('  ' + $x) }
    } else { [void]$l.Add('Sin avisos ni errores recientes en el registro.') }
    return ($l -join "`r`n")
}

function Gui-CopiarDiagnostico {
    try {
        $lineas = @($GUI.rtb.Lines | Where-Object { $_ -match '\[error\]|\[aviso\]|no se pudo|Error' } | Select-Object -Last 30)
        [System.Windows.Forms.Clipboard]::SetText((Texto-Diagnostico $lineas))
        Gui-Log (U '[ok] Diagn\u00f3stico copiado al portapapeles: pegalo en el mensaje donde pidas ayuda.') 'Green'
    } catch { Gui-Log ('[error] No se pudo copiar el diagnostico: ' + $_.Exception.Message) 'Red' }
}

# ---------- Perfiles, busqueda y listas de aplicaciones ----------
function Gui-AplicarPerfilOpt($perfil) {
    foreach ($k in @($GUI.checks.Keys)) { $GUI.checks[$k].Checked = (@($perfil.Ids) -contains $k) }
    Gui-Log ((U 'Perfil seleccionado: ') + $perfil.Nombre + ' - ' + $perfil.Desc) 'Cyan'
}

function Gui-ParsearIds([string]$texto) {
    $ok = @(); $mal = @()
    foreach ($t in @($texto -split '[,;\s]+')) {
        $t = $t.Trim()
        if (-not $t) { continue }
        if ($t -match '^[A-Za-z0-9][A-Za-z0-9.+_-]{1,100}$') { $ok += $t } else { $mal += $t }
    }
    return [pscustomobject]@{ Validos = @($ok | Select-Object -Unique); Invalidos = @($mal) }
}

function Gui-IdsSeleccionados {
    $ids = @()
    foreach ($k in @($GUI.apps.Keys)) { if ($GUI.apps[$k].Checked) { $ids += $k } }
    return $ids
}

function Gui-ContarApps {
    $n = @(Gui-IdsSeleccionados).Count + @((Gui-ParsearIds $GUI.txtExtra.Text).Validos).Count
    $GUI.lblSel.Text = ([string]$n + ' ' + (U 'seleccionadas'))
}

function Gui-MarcarApps($ids) {
    foreach ($k in @($GUI.apps.Keys)) { $GUI.apps[$k].Checked = (@($ids) -contains $k) }
    Gui-ContarApps
}

# Arma la lista de aplicaciones por grupos segun lo que se escriba en Buscar (las casillas se conservan)
function Gui-RellenarApps {
    $filtro = ([string]$GUI.txtBuscar.Text).Trim()
    $patron = '*' + [System.Management.Automation.WildcardPattern]::Escape($filtro) + '*'
    foreach ($cb in @($GUI.apps.Values)) { if ($cb.Parent) { $cb.Parent.Controls.Remove($cb) } }
    $viejo = $GUI.tblApp
    $tbl = New-Object System.Windows.Forms.TableLayoutPanel
    $tbl.Dock = 'Top'; $tbl.AutoSize = $true; $tbl.ColumnCount = 1
    [void]$tbl.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    $hay = $false
    foreach ($grupo in @($GUI.gruposApp)) {
        $lista = @($CatalogoApps | Where-Object { $_.Grupo -eq $grupo -and ($filtro -eq '' -or $_.Nombre -like $patron -or $_.Id -like $patron) })
        if ($lista.Count -eq 0) { continue }
        $hay = $true
        $lg = Gui-Etiqueta $grupo 'acento'; $lg.Font = $GUI.fuenteSub; $lg.Margin = New-Object System.Windows.Forms.Padding(2, 10, 0, 4)
        $tbl.Controls.Add($lg)
        $tg = Gui-Tarjeta 1
        $grid = New-Object System.Windows.Forms.TableLayoutPanel
        $grid.Tag = 'tarjeta'; $grid.Dock = 'Fill'; $grid.AutoSize = $true; $grid.ColumnCount = 3
        $grid.RowCount = [int][math]::Ceiling($lista.Count / 3)
        for ($ci = 0; $ci -lt 3; $ci++) { [void]$grid.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 33.33)) }
        for ($ri = 0; $ri -lt $grid.RowCount; $ri++) { [void]$grid.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Absolute, 30)) }
        $n = 0
        foreach ($app in $lista) {
            $grid.Controls.Add($GUI.apps[$app.Id], ($n % 3), [int][math]::Floor($n / 3))
            $n++
        }
        $tg.Controls.Add($grid, 0, 0)
        $tbl.Controls.Add($tg)
    }
    if (-not $hay) {
        $ln = Gui-Etiqueta (U 'Ninguna aplicaci\u00f3n coincide con la b\u00fasqueda.') 'tenue'
        $ln.Margin = New-Object System.Windows.Forms.Padding(2, 14, 0, 0)
        $tbl.Controls.Add($ln)
    }
    $GUI.scrollApp.Controls.Add($tbl)
    if ($viejo) { $GUI.scrollApp.Controls.Remove($viejo); $viejo.Dispose() }
    $GUI.tblApp = $tbl
    Gui-Tintar $tbl
}

function Gui-GuardarListaApps {
    $ids = @(@(Gui-IdsSeleccionados) + @((Gui-ParsearIds $GUI.txtExtra.Text).Validos) | Select-Object -Unique)
    if ($ids.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show((U 'Marc\u00e1 al menos una aplicaci\u00f3n antes de guardar la lista.'), 'Aplicaciones', 'OK', 'Information'); return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Title = (U 'Guardar mi lista de aplicaciones'); $dlg.Filter = 'Lista de aplicaciones (*.txt)|*.txt'
    $dlg.InitialDirectory = (Ruta-Escritorio); $dlg.FileName = 'mis_aplicaciones.txt'
    if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    try {
        Set-Content -LiteralPath $dlg.FileName -Value (@('# Lista de aplicaciones: un ID de winget por linea. Las lineas con # se ignoran.') + $ids) -Encoding UTF8
        $GUI.actividad = $true
        Gui-Log ('[ok] Lista guardada: ' + $dlg.FileName + ' (' + $ids.Count + ' aplicaciones)') 'Green'
    } catch { Gui-Log ('[error] No se pudo guardar la lista: ' + $_.Exception.Message) 'Red' }
}

function Gui-CargarListaApps {
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = (U 'Cargar lista de aplicaciones'); $dlg.Filter = 'Lista de aplicaciones (*.txt)|*.txt|Todos los archivos (*.*)|*.*'
    $dlg.InitialDirectory = (Ruta-Escritorio)
    if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    try {
        $lineas = @()
        foreach ($l in @(Get-Content -LiteralPath $dlg.FileName -Encoding UTF8)) { $x = ([string]$l).Trim(); if ($x -and -not $x.StartsWith('#')) { $lineas += $x } }
        $p = Gui-ParsearIds ($lineas -join ',')
        $enCatalogo = @($p.Validos | Where-Object { $GUI.apps.ContainsKey($_) })
        $otros = @($p.Validos | Where-Object { -not $GUI.apps.ContainsKey($_) })
        Gui-MarcarApps $enCatalogo
        $GUI.txtExtra.Text = ($otros -join ', ')
        Gui-ContarApps
        Gui-Log ('[ok] Lista cargada: ' + $enCatalogo.Count + ' del catalogo y ' + $otros.Count + ' IDs personalizados.') 'Green'
        if (@($p.Invalidos).Count -gt 0) { Gui-Log ('[aviso] Se ignoraron lineas con formato invalido: ' + (@($p.Invalidos) -join ', ')) 'Yellow' }
    } catch { Gui-Log ('[error] No se pudo leer la lista: ' + $_.Exception.Message) 'Red' }
}

function Gui-ExportarApps {
    if (-not (Buscar-Winget)) { [void][System.Windows.Forms.MessageBox]::Show((U 'winget no est\u00e1 instalado. Presion\u00e1 primero el bot\u00f3n Instalar winget.'), 'winget', 'OK', 'Warning'); return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Title = (U 'Exportar aplicaciones instaladas'); $dlg.Filter = 'Lista de winget (*.json)|*.json'
    $dlg.InitialDirectory = (Ruta-Escritorio); $dlg.FileName = 'aplicaciones_instaladas.json'
    if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    Gui-Lanzar @('-ExportarApps', $dlg.FileName, '-SinPreguntas') (U 'Exportando aplicaciones instaladas')
}

function Gui-ImportarApps {
    if (-not (Buscar-Winget)) { [void][System.Windows.Forms.MessageBox]::Show((U 'winget no est\u00e1 instalado. Presion\u00e1 primero el bot\u00f3n Instalar winget.'), 'winget', 'OK', 'Warning'); return }
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = (U 'Instalar desde una lista'); $dlg.Filter = 'Lista de winget (*.json)|*.json'
    $dlg.InitialDirectory = (Ruta-Escritorio)
    if ($dlg.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $m = (U 'Se van a instalar todas las aplicaciones de esa lista. Puede tardar bastante. \u00bfContinuar?')
    if ([System.Windows.Forms.MessageBox]::Show($m, 'Instalar', 'YesNo', 'Question') -ne 'Yes') { return }
    if (-not (Gui-ConfirmarPrechequeo)) { return }
    Gui-Lanzar @('-ImportarApps', $dlg.FileName, '-SinPreguntas') (U 'Instalando desde la lista')
}

function Gui-InformeBateria {
    $ruta = Join-Path $env:TEMP ('optimizador_bateria_{0}.html' -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
    [void]$GUI.temporales.Add($ruta)
    $GUI.form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        $p = Start-Process -FilePath 'powercfg.exe' -ArgumentList ('/batteryreport /output "' + $ruta + '" /duration 14') -WindowStyle Hidden -PassThru -Wait
        if (Test-Path -LiteralPath $ruta) { Start-Process $ruta }
        else { [void][System.Windows.Forms.MessageBox]::Show((U 'No se pudo generar el informe de bater\u00eda (\u00bfeste equipo tiene bater\u00eda?).'), 'Informe', 'OK', 'Information') }
    } catch { Gui-Log ('[error] Informe de bateria: ' + $_.Exception.Message) 'Red' }
    finally { $GUI.form.Cursor = [System.Windows.Forms.Cursors]::Default }
}

# Optimizar: Simular (no cambia nada) o Ejecutar (aplica de verdad). Son botones separados: nunca queda "simular" marcado de antes.
function Gui-EjecutarOpciones([bool]$simular) {
    $sel = @($CatalogoOpciones | Where-Object { $GUI.checks[$_.Id].Checked })
    if ($sel.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show((U 'Marc\u00e1 al menos una opci\u00f3n.'), 'Optimizador', 'OK', 'Information'); return }
    $nombres = ($sel | ForEach-Object { '- ' + $_.Texto }) -join "`n"
    $flags = @()
    foreach ($o in $sel) { $flags += "-$($o.Id)" }
    if ($simular) {
        $flags += '-Simular'
    } else {
        $msg = (U 'Se van a aplicar estos cambios al sistema:\n\n') + $nombres + (U '\n\nAntes se crea un punto de restauraci\u00f3n. \u00bfContinuar?')
        if ([System.Windows.Forms.MessageBox]::Show($msg, 'Confirmar', 'YesNo', 'Question') -ne 'Yes') { return }
        if (-not (Gui-ConfirmarPrechequeo)) { return }
        if ($GUI.checks['DesactivarOneDrive'].Checked) {
            $cuentas = @(Get-ChildItem -Path 'HKCU:\Software\Microsoft\OneDrive\Accounts' -ErrorAction SilentlyContinue)
            if ($cuentas.Count -gt 0) {
                $m2 = (U 'OneDrive tiene una cuenta iniciada. Si ten\u00e9s archivos solo en la nube dejar\u00e1n de estar disponibles. \u00bfDesactivar OneDrive igual?')
                if ([System.Windows.Forms.MessageBox]::Show($m2, 'OneDrive', 'YesNo', 'Warning') -eq 'Yes') { $flags += '-ConfirmarOneDrive' }
            }
        }
    }
    $flags += '-SinPreguntas'
    if ($simular) {
        Gui-Lanzar $flags 'Simulando' { Gui-CargarInicio; Gui-Log (U 'Simulaci\u00f3n terminada: no se cambi\u00f3 nada. Si te parece bien, presion\u00e1 Ejecutar.') 'Cyan' }
    } else {
        Gui-Lanzar $flags 'Ejecutando' { Gui-CargarInicio }
    }
}

function Gui-DnsSeleccionado {
    foreach ($k in @($GUI.dnsRadios.Keys)) { if ($GUI.dnsRadios[$k].Checked) { return $k } }
    return $null
}

function Gui-ActualizarDns {
    try { $GUI.lblDnsActual.Text = ((U 'DNS actual:\n') + ((Texto-DnsActual) -join "`n")) }
    catch { $GUI.lblDnsActual.Text = (U 'No se pudo leer el DNS actual.') }
}

function Gui-RevisarVersion {
    try {
        $GUI.versionTicks = 0
        $GUI.jobVersion = Start-Job -ScriptBlock { param($u) try { Invoke-RestMethod -Uri $u -TimeoutSec 10 } catch { '' } } -ArgumentList $UrlScript
        $GUI.timerVersion.Start()
    } catch {}
}

function Gui-DialogoHistorial {
    try { Recargar-Estado } catch {}
    $items = @(Texto-Historial)
    if ($items.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show((U 'Todav\u00eda no hay cambios guardados para deshacer.'), (U 'Historial de cambios'), 'OK', 'Information'); return }
    $GUI.idsRestaurar = @()
    $d = New-Object System.Windows.Forms.Form
    $d.Text = (U 'Historial de cambios'); $d.Size = New-Object System.Drawing.Size(900, 580); $d.StartPosition = 'CenterParent'
    $d.ShowInTaskbar = $false; $d.Font = $GUI.fuente; $d.MinimumSize = New-Object System.Drawing.Size(700, 420)
    $lay = New-Object System.Windows.Forms.TableLayoutPanel
    $lay.Dock = 'Fill'; $lay.ColumnCount = 1; $lay.RowCount = 3; $lay.Padding = New-Object System.Windows.Forms.Padding(12)
    [void]$lay.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$lay.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$lay.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$lay.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    $lbl = Gui-Etiqueta (U 'Marc\u00e1 lo que quer\u00e9s deshacer y presion\u00e1 Restaurar marcados. Lo que no marques queda guardado.') 'tenue' 800
    $lbl.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $lay.Controls.Add($lbl, 0, 0)
    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = 'Details'; $lv.CheckBoxes = $true; $lv.FullRowSelect = $true; $lv.GridLines = $false; $lv.Dock = 'Fill'
    [void]$lv.Columns.Add('Tipo', 170); [void]$lv.Columns.Add('Detalle', 600)
    foreach ($it in $items) {
        $li = New-Object System.Windows.Forms.ListViewItem([string]$it.Tipo)
        [void]$li.SubItems.Add([string]$it.Texto)
        $li.Tag = [string]$it.Clave
        [void]$lv.Items.Add($li)
    }
    $lv.Add_Resize({ param($s, $e) Gui-AjustarColumnas $s @(170, 0) })
    $lay.Controls.Add($lv, 0, 1)
    $fb = New-Object System.Windows.Forms.FlowLayoutPanel
    $fb.AutoSize = $true; $fb.Dock = 'Fill'; $fb.Margin = New-Object System.Windows.Forms.Padding(0, 8, 0, 0)
    $bTodo = Gui-Boton 'Marcar todo' ''; $bNada = Gui-Boton 'Desmarcar todo' ''
    $bRest = Gui-Boton 'Restaurar marcados' 'primario'; $bCerr = Gui-Boton 'Cerrar' ''
    $fb.Controls.Add($bRest); $fb.Controls.Add($bTodo); $fb.Controls.Add($bNada); $fb.Controls.Add($bCerr)
    $lay.Controls.Add($fb, 0, 2)
    $d.Controls.Add($lay)
    $bTodo.Add_Click({ foreach ($x in $lv.Items) { $x.Checked = $true } })
    $bNada.Add_Click({ foreach ($x in $lv.Items) { $x.Checked = $false } })
    $bCerr.Add_Click({ param($s, $e) $s.FindForm().Close() })
    $bRest.Add_Click({
        param($s, $e)
        $ids = @(); foreach ($x in $lv.CheckedItems) { $ids += [string]$x.Tag }
        if ($ids.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show((U 'Marc\u00e1 al menos un cambio.'), (U 'Historial de cambios'), 'OK', 'Information'); return }
        $m = ([string]$ids.Count + (U ' cambio(s) se van a deshacer. Las apps eliminadas no se restauran con esto. \u00bfContinuar?'))
        if ([System.Windows.Forms.MessageBox]::Show($m, (U 'Restaurar'), 'YesNo', 'Question') -ne 'Yes') { return }
        $GUI.idsRestaurar = $ids
        $s.FindForm().Close()
    })
    Gui-Tintar $d
    $d.Add_Shown({ param($s, $e) Gui-BarraTitulo $s $GUI.oscuro; Gui-AjustarColumnas $lv @(170, 0) })
    [void]$d.ShowDialog($GUI.form)
    if (@($GUI.idsRestaurar).Count -gt 0) {
        $ids = @($GUI.idsRestaurar); $GUI.idsRestaurar = @()
        Gui-Lanzar @('-RestaurarIds', ($ids -join ','), '-SinPreguntas') (U 'Restaurando los cambios elegidos') { Gui-CargarInicio }
    }
}

function Gui-EjecutarReparacion([string]$id) {
    $def = @($CatalogoReparaciones | Where-Object { $_.Id -eq $id }) | Select-Object -First 1
    if (-not $def) { return }
    if ($def.Aviso) {
        if ([System.Windows.Forms.MessageBox]::Show($def.Aviso, $def.Texto, 'YesNo', 'Question') -ne 'Yes') { return }
    }
    Gui-Lanzar @('-Reparar', $id, '-SinPreguntas') $def.Texto
}

function Gui-IdsRespaldo {
    $ids = @()
    foreach ($k in @($GUI.checksResp.Keys)) { if ($GUI.checksResp[$k].Checked) { $ids += $k } }
    return $ids
}

# Modo de prueba: guarda una imagen de cada pagina (y del registro) para revisar el aspecto sin abrir la ventana a mano
function Gui-Capturar([string]$carpeta) {
    New-Item -ItemType Directory -Path $carpeta -Force | Out-Null
    if ($CapturarJson -and (Test-Path -LiteralPath $CapturarJson)) {
        try { $GUI.jsonAud = $CapturarJson; Gui-CargarAuditoria } catch { Gui-Log ('[error] datos de la auditoria: ' + $_.Exception.Message) 'Red' }
    }
    $f = $GUI.form
    foreach ($k in @('optimizar', 'seguridad', 'aplicaciones', 'dns', 'reparar', 'respaldo', 'inicio', 'informe')) {
        Gui-IrA $k
        if ($k -eq 'informe') { try { Gui-Informe } catch {} }
        for ($i = 0; $i -lt 6; $i++) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 120 }
        $bmp = New-Object System.Drawing.Bitmap($f.Width, $f.Height)
        try {
            $f.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $f.Width, $f.Height)))
            $bmp.Save((Join-Path $carpeta ($k + '.png')), [System.Drawing.Imaging.ImageFormat]::Png)
        } catch { Gui-Log ('[error] DrawToBitmap ' + $k + ': ' + $_.Exception.Message) 'Red' } finally { $bmp.Dispose() }
        try {
            $r = $f.Bounds
            $b2 = New-Object System.Drawing.Bitmap($r.Width, $r.Height)
            $g2 = [System.Drawing.Graphics]::FromImage($b2)
            $g2.CopyFromScreen($r.Location, [System.Drawing.Point]::Empty, $r.Size)
            $g2.Dispose()
            $b2.Save((Join-Path $carpeta ($k + '.pantalla.png')), [System.Drawing.Imaging.ImageFormat]::Png)
            $b2.Dispose()
        } catch {}
    }
    try { Set-Content -LiteralPath (Join-Path $carpeta 'registro_ventana.txt') -Value $GUI.rtb.Text -Encoding UTF8 } catch {}
    $info = @("Tema oscuro: $($GUI.oscuro)", "Escala DPI: $($GUI.escala)", "Tamano de la ventana: $($f.Width) x $($f.Height)", "Pantalla: $([System.Windows.Forms.Screen]::PrimaryScreen.Bounds.Width) x $([System.Windows.Forms.Screen]::PrimaryScreen.Bounds.Height)")
    try { Set-Content -LiteralPath (Join-Path $carpeta 'info.txt') -Value $info -Encoding UTF8 } catch {}
}

function Mostrar-Gui {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'la consola no es STA' }
    $GUI.nativo = Gui-Nativo
    if ($GUI.nativo -and -not $SinDpi) { try { [void][TemaNativo]::SetProcessDPIAware() } catch {} }
    if ($GUI.nativo -and [Environment]::OSVersion.Version.Build -ge 18362) { try { [void][TemaNativo]::SetPreferredAppMode(1); [TemaNativo]::FlushMenuThemes() } catch {} }
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $GUI.versionTicks = 0; $GUI.jobVersion = $null; $GUI.idsRestaurar = @(); $GUI.checksResp = @{}
    $GUI.scriptLocal = $null
    $GUI.perfilesOpt = @{}; $GUI.checks = @{}; $GUI.apps = @{}; $GUI.proc = $null; $GUI.ocupado = $false; $GUI.jsonAud = $null; $GUI.cargando = $false
    $GUI.informes = New-Object System.Collections.ArrayList; $GUI.temporales = New-Object System.Collections.ArrayList; $GUI.actividad = $false
    $GUI.oscuro = (Gui-TemaOscuro)
    $GUI.tema = (Gui-Paleta $GUI.oscuro)
    $GUI.fuente = New-Object System.Drawing.Font('Segoe UI', 9.5)
    $GUI.fuenteNeg = New-Object System.Drawing.Font('Segoe UI Semibold', 9.5)
    $GUI.fuenteGrande = New-Object System.Drawing.Font('Segoe UI Semibold', 20)
    $GUI.fuenteStat = New-Object System.Drawing.Font('Segoe UI Semibold', 16)
    $GUI.escala = 1.0
    $fuenteTitulo = New-Object System.Drawing.Font('Segoe UI Semibold', 16)
    $fuenteSub = New-Object System.Drawing.Font('Segoe UI Semibold', 11)
    $GUI.fuenteSub = $fuenteSub
    $GUI.perfilesApps = @{}

    $form = New-Object System.Windows.Forms.Form
    $form.Text = (U 'Optimizador y seguridad de Windows') + ' v' + $ScriptVersion
    $form.AutoScaleDimensions = New-Object System.Drawing.SizeF(96, 96)
    $form.AutoScaleMode = 'Dpi'
    $form.Font = $GUI.fuente
    $wa = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $form.Size = New-Object System.Drawing.Size([math]::Min(1040, $wa.Width), [math]::Min(800, ($wa.Height - 10)))
    $form.MinimumSize = New-Object System.Drawing.Size([math]::Min(900, $wa.Width), [math]::Min(640, ($wa.Height - 30)))
    $form.StartPosition = 'CenterScreen'
    $GUI.form = $form

    $tt = New-Object System.Windows.Forms.ToolTip
    $tt.AutoPopDelay = 30000; $tt.InitialDelay = 250; $tt.ReshowDelay = 100

    # ===== estructura: barra lateral | (encabezado + paginas, registro) ; barra de estado abajo =====
    $root = New-Object System.Windows.Forms.TableLayoutPanel
    $root.Dock = 'Fill'; $root.ColumnCount = 2; $root.RowCount = 2
    [void]$root.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Absolute, 190))
    [void]$root.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$root.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$root.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    $form.Controls.Add($root)

    # ----- datos del equipo y sugerencias (se muestran en la pagina Optimizar) -----
    if ($equipo.Portatil) { $tipoEq = (U 'Port\u00e1til') } else { $tipoEq = 'Escritorio' }
    $sugGui = @()
    if ($tipoDisco -eq 'HDD') { $sugGui += (U 'Disco mec\u00e1nico (HDD): el perfil PC lenta incluye desactivar la indexaci\u00f3n y revisar el disco.') }
    if ($equipo.RamGB -gt 0 -and $equipo.RamGB -le 4) { $sugGui += ((U 'Poca RAM ({0} GB): prob\u00e1 el perfil PC lenta y desactiv\u00e1 programas de inicio.') -f $equipo.RamGB) }
    if ($equipo.Portatil) { $sugGui += (U 'Port\u00e1til: el perfil Port\u00e1til cuida la bater\u00eda; M\u00e1ximo rendimiento gasta m\u00e1s.') }
    if ($esWin11) { $sugGui += (U 'Windows 11: Optimizar tambi\u00e9n desactiva Widgets, Chat y Copilot.') }
    else { $sugGui += (U 'Windows 10: asegurate de tener las actualizaciones de seguridad extendidas (ESU).') }
    $sugGui += (U 'La pesta\u00f1a Seguridad audita tu PC (solo lee) y te ofrece corregir lo que encuentre.')

    # ----- barra lateral -----
    $navPanel = New-Object System.Windows.Forms.FlowLayoutPanel
    $navPanel.Tag = 'nav'; $navPanel.Dock = 'Fill'; $navPanel.FlowDirection = 'TopDown'; $navPanel.WrapContents = $false
    $navPanel.Padding = New-Object System.Windows.Forms.Padding(0, 14, 0, 0)
    $GUI.navPanel = $navPanel
    $tNav = Gui-Etiqueta 'Optimizador' 'acento'; $tNav.Font = $fuenteTitulo; $tNav.Margin = New-Object System.Windows.Forms.Padding(16, 0, 8, 0)
    $navPanel.Controls.Add($tNav)
    $sNav = Gui-Etiqueta ("{0} {1}" -f $nombreSO, $equipo.Version) 'tenue' 165; $sNav.Margin = New-Object System.Windows.Forms.Padding(16, 0, 8, 0)
    $navPanel.Controls.Add($sNav)
    $vNav = Gui-Etiqueta ('v' + $ScriptVersion) 'tenue' 165; $vNav.Margin = New-Object System.Windows.Forms.Padding(16, 0, 8, 6)
    $navPanel.Controls.Add($vNav)
    $iNav = Gui-Etiqueta ("{0}`n{1} GB RAM | {2}`n{3}" -f $equipo.CPU, $equipo.RamGB, $tipoDisco, $tipoEq) 'tenue' 165; $iNav.Margin = New-Object System.Windows.Forms.Padding(16, 0, 8, 14)
    $navPanel.Controls.Add($iNav)
    $lblNueva = Gui-Etiqueta '' 'aviso' 165; $lblNueva.Margin = New-Object System.Windows.Forms.Padding(16, 0, 8, 10); $lblNueva.Visible = $false
    $navPanel.Controls.Add($lblNueva); $GUI.lblVersionNueva = $lblNueva
    $GUI.nav = @{}; $GUI.paginas = @{}
    $orden = @(@('optimizar', 'Optimizar'), @('seguridad', 'Seguridad'), @('aplicaciones', 'Aplicaciones'), @('dns', 'DNS privado'), @('reparar', 'Reparar'), @('respaldo', 'Respaldo'), @('inicio', 'Inicio'), @('informe', 'Informe'))
    foreach ($par in $orden) {
        $b = New-Object System.Windows.Forms.Button
        $b.Text = '   ' + $par[1]; $b.Tag = 'nav'; $b.Width = 190; $b.Height = 42; $b.TextAlign = 'MiddleLeft'; $b.Margin = New-Object System.Windows.Forms.Padding(0)
        $b.Name = $par[0]
        $b.Add_Click({ param($s, $e) Gui-IrA ([string]$s.Name) })
        $navPanel.Controls.Add($b)
        $GUI.nav[$par[0]] = $b
    }
    $root.Controls.Add($navPanel, 0, 0)

    # ----- zona derecha: contenido arriba, registro abajo -----
    $split = New-Object System.Windows.Forms.SplitContainer
    $split.Dock = 'Fill'; $split.Orientation = 'Horizontal'; $split.SplitterWidth = 5; $split.FixedPanel = 'Panel2'
    $GUI.split = $split
    $root.Controls.Add($split, 1, 0)

    $der = New-Object System.Windows.Forms.TableLayoutPanel
    $der.Dock = 'Fill'; $der.ColumnCount = 1; $der.RowCount = 1
    [void]$der.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$der.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    $split.Panel1.Controls.Add($der)
    $GUI.contenido = $der


    $pag = New-Object System.Windows.Forms.Panel
    $pag.Dock = 'Fill'; $pag.AutoScroll = $true
    $GUI.pag = $pag
    $GUI.alturaMin = @{ optimizar = 400; seguridad = 470; aplicaciones = 450; dns = 560; reparar = 400; respaldo = 440; inicio = 400; informe = 470 }
    $der.Controls.Add($pag, 0, 0)

    $rtb = New-Object System.Windows.Forms.RichTextBox
    $rtb.Tag = 'registro'; $rtb.Dock = 'Fill'; $rtb.ReadOnly = $true; $rtb.BorderStyle = 'None'
    $rtb.BackColor = [System.Drawing.Color]::FromArgb(28, 28, 28); $rtb.ForeColor = [System.Drawing.Color]::FromArgb(215, 215, 215)
    $rtb.Font = New-Object System.Drawing.Font('Consolas', 9.5); $rtb.WordWrap = $true; $rtb.DetectUrls = $false
    $split.Panel2.Controls.Add($rtb)
    $GUI.rtb = $rtb

    # ----- barra de estado -----
    $barra = New-Object System.Windows.Forms.FlowLayoutPanel
    $barra.AutoSize = $true; $barra.Dock = 'Fill'; $barra.Padding = New-Object System.Windows.Forms.Padding(8, 4, 8, 4)
    $btnCancelar = Gui-Boton 'Cancelar tarea' ''; $btnCancelar.Enabled = $false
    $btnLimpiar = Gui-Boton 'Limpiar registro' ''
    $btnGuardar = Gui-Boton 'Guardar registro...' ''
    $btnDiag = Gui-Boton (U 'Copiar diagn\u00f3stico') ''
    $barra.Controls.Add($btnCancelar); $barra.Controls.Add($btnLimpiar); $barra.Controls.Add($btnGuardar); $barra.Controls.Add($btnDiag)
    $GUI.btnCancelar = $btnCancelar
    $pb = New-Object System.Windows.Forms.ProgressBar
    $pb.Style = 'Marquee'; $pb.Width = 140; $pb.Visible = $false; $pb.MarqueeAnimationSpeed = 30; $pb.Margin = New-Object System.Windows.Forms.Padding(8, 9, 8, 0)
    $barra.Controls.Add($pb); $GUI.progreso = $pb
    $lblEstado = Gui-Etiqueta '' 'tenue'; $lblEstado.Margin = New-Object System.Windows.Forms.Padding(0, 10, 12, 0)
    $barra.Controls.Add($lblEstado); $GUI.lblEstado = $lblEstado
    $root.Controls.Add($barra, 0, 1); $root.SetColumnSpan($barra, 2)

    # ----- temporizadores: salida del proceso hijo y tema del sistema -----
    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 400
    $GUI.timer = $timer
    $timer.Add_Tick({
        try { Gui-LeerSalida $false } catch {}
        if ($GUI.proc -and $GUI.proc.HasExited) {
            $GUI.timer.Stop()
            try { Gui-LeerSalida $true } catch {}
            try {
                if ((Test-Path -LiteralPath $GUI.err) -and ((Get-Item -LiteralPath $GUI.err).Length -gt 0)) {
                    foreach ($e in ([System.IO.File]::ReadAllText($GUI.err, $GUI.enc) -split "`r?`n")) { if ($e.Trim()) { Gui-Log "[error] $e" 'Red' } }
                }
            } catch {}
            $GUI.proc = $null
            Gui-Ocupado $false ''
            Gui-Log '>>> Terminado.' 'Cyan'
            $cb = $GUI.alTerminar; $GUI.alTerminar = $null
            if ($cb) { try { & $cb } catch { Gui-Log "[error] $($_.Exception.Message)" 'Red' } }
        }
    })
    $timerTema = New-Object System.Windows.Forms.Timer
    $timerTema.Interval = 3000
    $GUI.timerTema = $timerTema
    $timerTema.Add_Tick({ try { if ((Gui-TemaOscuro) -ne $GUI.oscuro) { Gui-AplicarTodo } } catch {} })
    $timerVer = New-Object System.Windows.Forms.Timer
    $timerVer.Interval = 1500
    $GUI.timerVersion = $timerVer
    $timerVer.Add_Tick({
        $j = $GUI.jobVersion
        if (-not $j) { $GUI.timerVersion.Stop(); return }
        $GUI.versionTicks = $GUI.versionTicks + 1
        $terminado = (($j.State -eq 'Completed') -or ($j.State -eq 'Failed') -or ($j.State -eq 'Stopped'))
        if ($terminado -or $GUI.versionTicks -gt 20) {
            $GUI.timerVersion.Stop()
            try {
                $txt = [string](Receive-Job -Job $j -ErrorAction SilentlyContinue)
                Remove-Job -Job $j -Force -ErrorAction SilentlyContinue
                $v = Version-Remota $txt
                if ($v -and (Comparar-Version $ScriptVersion $v)) {
                    $GUI.lblVersionNueva.Text = ((U 'Hay una versi\u00f3n nueva (v') + $v + (U '). Cerr\u00e1 y volv\u00e9 a ejecutar el comando.'))
                    $GUI.lblVersionNueva.Visible = $true
                }
            } catch {}
            $GUI.jobVersion = $null
        }
    })

    $btnCancelar.Add_Click({
        if ($GUI.proc -and -not $GUI.proc.HasExited) {
            $r = [System.Windows.Forms.MessageBox]::Show((U 'Se va a cortar la tarea en curso. Si estaba cambiando algo, puede quedar a medias (pod\u00e9s deshacer con Restaurar). \u00bfCancelar igual?'), 'Cancelar', 'YesNo', 'Warning')
            if ($r -eq 'Yes') { try { Start-Process -FilePath taskkill.exe -ArgumentList "/PID $($GUI.proc.Id) /T /F" -WindowStyle Hidden } catch {} }
        }
    })
    $btnLimpiar.Add_Click({ $GUI.rtb.Clear() })
    $btnGuardar.Add_Click({ if (Gui-GuardarRegistro) { Gui-Log (U '[ok] Registro guardado.') 'Green' } })
    $btnDiag.Add_Click({ Gui-CopiarDiagnostico })
    $form.Add_FormClosing({
        param($s, $e)
        if ($GUI.ocupado) {
            [void][System.Windows.Forms.MessageBox]::Show((U 'Hay una tarea en curso. Esper\u00e1 a que termine o us\u00e1 Cancelar tarea.'), 'Optimizador', 'OK', 'Information')
            $e.Cancel = $true
            return
        }
        if ($GUI.actividad) {
            $r = [System.Windows.Forms.MessageBox]::Show((U '\u00bfQuer\u00e9s guardar un registro de esta sesi\u00f3n?\n\nSe guarda un archivo de texto con todo lo que se ejecut\u00f3 (y el informe de la auditor\u00eda, si hiciste una).\nSi eleg\u00eds No, no se crea ning\u00fan archivo.'), (U 'Guardar registro'), 'YesNoCancel', 'Question')
            if ($r -eq 'Cancel') { $e.Cancel = $true; return }
            if ($r -eq 'Yes') { if (-not (Gui-GuardarRegistro)) { $e.Cancel = $true; return } }
        }
        try { $GUI.timerTema.Stop(); $GUI.timerVersion.Stop(); if ($GUI.jobVersion) { Remove-Job -Job $GUI.jobVersion -Force -ErrorAction SilentlyContinue } } catch {}
        Limpiar-Temporales $GUI.temporales
    })

    # =========================== Pagina OPTIMIZAR ===========================
    $pOpt = New-Object System.Windows.Forms.TableLayoutPanel
    $pOpt.Dock = 'Fill'; $pOpt.ColumnCount = 1; $pOpt.RowCount = 5; $pOpt.Padding = New-Object System.Windows.Forms.Padding(18, 8, 18, 8)
    [void]$pOpt.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$pOpt.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pOpt.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pOpt.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pOpt.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$pOpt.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    $tOpt = Gui-Etiqueta 'Optimizar' ''; $tOpt.Font = $fuenteTitulo
    $pOpt.Controls.Add($tOpt, 0, 0)
    $lblSug = Gui-Etiqueta ((($sugGui | ForEach-Object { '- ' + $_ }) -join "`n")) 'aviso' 780
    $lblSug.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $pOpt.Controls.Add($lblSug, 0, 1)
    $fPerf = New-Object System.Windows.Forms.FlowLayoutPanel
    $fPerf.AutoSize = $true; $fPerf.Dock = 'Fill'; $fPerf.WrapContents = $false
    $lblPerf = Gui-Etiqueta 'Perfiles:' 'tenue'; $lblPerf.Margin = New-Object System.Windows.Forms.Padding(0, 9, 10, 0)
    $fPerf.Controls.Add($lblPerf)
    foreach ($pf in $PerfilesOpt) {
        $bp = Gui-Boton $pf.Nombre ''
        $bp.MinimumSize = New-Object System.Drawing.Size(0, 30); $bp.Name = $pf.Nombre
        $GUI.perfilesOpt[$pf.Nombre] = $pf
        $bp.Add_Click({ param($s, $e) Gui-AplicarPerfilOpt $GUI.perfilesOpt[[string]$s.Name] })
        $tt.SetToolTip($bp, $pf.Desc)
        $fPerf.Controls.Add($bp)
    }
    $pOpt.Controls.Add($fPerf, 0, 2)
    $scrollOpt = New-Object System.Windows.Forms.Panel
    $scrollOpt.Dock = 'Fill'; $scrollOpt.AutoScroll = $true
    $tblOpt = New-Object System.Windows.Forms.TableLayoutPanel
    $tblOpt.Dock = 'Top'; $tblOpt.AutoSize = $true; $tblOpt.ColumnCount = 1
    [void]$tblOpt.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    foreach ($op in $CatalogoOpciones) {
        if ($op.Id -eq 'Optimizar') { $lb = Gui-Etiqueta 'Principal' 'tenue'; $lb.Margin = New-Object System.Windows.Forms.Padding(2, 6, 0, 4); $tblOpt.Controls.Add($lb) }
        if ($op.Id -eq 'QuitarXbox') { $lb = Gui-Etiqueta 'Extras (opcionales)' 'tenue'; $lb.Margin = New-Object System.Windows.Forms.Padding(2, 12, 0, 4); $tblOpt.Controls.Add($lb) }
        $card = Gui-Tarjeta 2
        $cb = New-Object System.Windows.Forms.CheckBox
        $cb.Text = $op.Texto; $cb.AutoSize = $true; $cb.Checked = [bool]$op.Default; $cb.Tag = $op; $cb.Font = $GUI.fuenteNeg
        $cb.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 2)
        $desc = Gui-Etiqueta $op.Desc 'tenue' 640
        $desc.Margin = New-Object System.Windows.Forms.Padding(20, 0, 0, 0)
        if ($op.Riesgo -like 'Con*') { $rolR = 'riesgo:efectos' } else { $rolR = 'riesgo:bajo' }
        $chip = Gui-Etiqueta (('Riesgo: ') + $op.Riesgo + "`n" + (U 'Reversible: ') + $op.Rev) $rolR 180
        $chip.TextAlign = 'TopRight'; $chip.Margin = New-Object System.Windows.Forms.Padding(12, 0, 0, 0)
        $card.Controls.Add($cb, 0, 0); $card.Controls.Add($desc, 0, 1); $card.Controls.Add($chip, 1, 0); $card.SetRowSpan($chip, 2)
        $tt.SetToolTip($cb, (Gui-TextoAyuda $op))
        $tblOpt.Controls.Add($card)
        $GUI.checks[$op.Id] = $cb
    }
    $scrollOpt.Controls.Add($tblOpt)
    $pOpt.Controls.Add($scrollOpt, 0, 3)
    $fbOpt = New-Object System.Windows.Forms.FlowLayoutPanel; $fbOpt.AutoSize = $true; $fbOpt.Dock = 'Fill'
    $btnSim = Gui-Boton 'Simular (no cambia nada)' ''
    $btnEj = Gui-Boton 'Ejecutar' 'primario'
    $btnRest = Gui-Boton 'Restaurar cambios...' ''
    $btnHist = Gui-Boton (U 'Historial de cambios...') ''
    $tt.SetToolTip($btnHist, (U 'Muestra todo lo que se cambi\u00f3 y permite deshacer solo lo que elijas.'))
    $tt.SetToolTip($btnSim, (U 'Muestra qu\u00e9 har\u00eda con las opciones marcadas, sin cambiar nada en tu PC.'))
    $tt.SetToolTip($btnEj, (U 'Aplica de verdad las opciones marcadas (antes se crea un punto de restauraci\u00f3n).'))
    $fbOpt.Controls.Add($btnSim); $fbOpt.Controls.Add($btnEj); $fbOpt.Controls.Add($btnRest); $fbOpt.Controls.Add($btnHist)
    $pOpt.Controls.Add($fbOpt, 0, 4)
    $GUI.paginas['optimizar'] = $pOpt

    $btnSim.Add_Click({ Gui-EjecutarOpciones $true })
    $btnEj.Add_Click({ Gui-EjecutarOpciones $false })
    $btnHist.Add_Click({ Gui-DialogoHistorial })
    $btnRest.Add_Click({
        $m = (U 'Se van a deshacer los cambios guardados por este programa (registro, servicios, tareas, energ\u00eda, Defender, firewall). Las apps eliminadas no se restauran. \u00bfContinuar?')
        if ([System.Windows.Forms.MessageBox]::Show($m, 'Restaurar', 'YesNo', 'Question') -eq 'Yes') { Gui-Lanzar @('-Restaurar', '-SinPreguntas') 'Restaurando cambios' }
    })

    # =========================== Pagina SEGURIDAD ===========================
    $pSeg = New-Object System.Windows.Forms.TableLayoutPanel
    $pSeg.Dock = 'Fill'; $pSeg.ColumnCount = 1; $pSeg.RowCount = 5; $pSeg.Padding = New-Object System.Windows.Forms.Padding(18, 8, 18, 8)
    [void]$pSeg.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$pSeg.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pSeg.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pSeg.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pSeg.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$pSeg.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Absolute, 120))
    $tSeg = Gui-Etiqueta 'Seguridad' ''; $tSeg.Font = $fuenteTitulo
    $pSeg.Controls.Add($tSeg, 0, 0)
    $fStats = New-Object System.Windows.Forms.FlowLayoutPanel; $fStats.AutoSize = $true; $fStats.Dock = 'Fill'
    $GUI.stPuntaje = Gui-Stat 'Puntaje orientativo' 'acento'
    $GUI.stProblemas = Gui-Stat 'Problemas' 'estado:problema'
    $GUI.stRevisar = Gui-Stat 'Para revisar' 'estado:revisar'
    $GUI.stCorrectos = Gui-Stat 'Correctos' 'estado:ok'
    foreach ($st in @($GUI.stPuntaje, $GUI.stProblemas, $GUI.stRevisar, $GUI.stCorrectos)) { $fStats.Controls.Add($st.Panel) }
    $pSeg.Controls.Add($fStats, 0, 1)
    $fAcc = New-Object System.Windows.Forms.FlowLayoutPanel; $fAcc.AutoSize = $true; $fAcc.Dock = 'Fill'
    $bAud = Gui-Boton 'Auditar ahora' 'primario'
    $bMarc = Gui-Boton 'Marcar las seguras' ''
    $bCorr = Gui-Boton 'Corregir marcados' ''
    $bInf = Gui-Boton 'Abrir informe completo' ''
    $fAcc.Controls.Add($bAud); $fAcc.Controls.Add($bMarc); $fAcc.Controls.Add($bCorr); $fAcc.Controls.Add($bInf)
    $pSeg.Controls.Add($fAcc, 0, 2)
    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = 'Details'; $lv.CheckBoxes = $true; $lv.FullRowSelect = $true; $lv.GridLines = $false; $lv.HideSelection = $false; $lv.Dock = 'Fill'
    $lv.MinimumSize = New-Object System.Drawing.Size(0, 150)
    $lv.Add_Resize({ param($s, $e) Gui-AjustarColumnas $s @(110, 0, 270) })
    [void]$lv.Columns.Add('Estado', 100); [void]$lv.Columns.Add((U 'Hallazgo'), 430); [void]$lv.Columns.Add((U 'Correcci\u00f3n'), 280)
    $pSeg.Controls.Add($lv, 0, 3)
    $GUI.lvSeg = $lv
    $det = Gui-Tarjeta 2
    $det.Dock = 'Fill'
    [void]$det.ColumnStyles.Clear()
    [void]$det.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$det.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Absolute, 230))
    $dt = New-Object System.Windows.Forms.Label
    $dt.Dock = 'Fill'; $dt.AutoSize = $false; $dt.Tag = ''
    $dt.Text = (U 'La auditor\u00eda solo lee: no cambia nada y tarda uno o dos minutos. Presion\u00e1 Auditar ahora, luego seleccion\u00e1 un hallazgo para ver el detalle y marc\u00e1 las correcciones que quieras aplicar.')
    $det.Controls.Add($dt, 0, 0)
    $GUI.detTexto = $dt
    $db = New-Object System.Windows.Forms.FlowLayoutPanel
    $db.FlowDirection = 'TopDown'; $db.WrapContents = $false; $db.Dock = 'Fill'; $db.AutoScroll = $false; $db.Tag = 'tarjeta'
    $det.Controls.Add($db, 1, 0)
    $GUI.detBotones = $db
    $pSeg.Controls.Add($det, 0, 4)
    $GUI.paginas['seguridad'] = $pSeg

    $lv.Add_ItemCheck({
        param($s, $e)
        $h = $s.Items[$e.Index].Tag
        if (-not $h -or -not $h.FixId -or $h.Nivel -eq 'ok') { $e.NewValue = $e.CurrentValue }
    })
    $lv.Add_SelectedIndexChanged({
        if ($GUI.lvSeg.SelectedItems.Count -gt 0) { Gui-MostrarDetalle $GUI.lvSeg.SelectedItems[0].Tag }
    })
    $lv.Add_DoubleClick({
        if ($GUI.lvSeg.SelectedItems.Count -gt 0) { Gui-DialogoHallazgo $GUI.lvSeg.SelectedItems[0].Tag }
    })
    $bAud.Add_Click({
        $GUI.jsonAud = Join-Path $env:TEMP ("optimizador_aud_{0}.json" -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
        $informeAud = [System.IO.Path]::ChangeExtension($GUI.jsonAud, '.txt')
        [void]$GUI.temporales.Add($GUI.jsonAud); [void]$GUI.temporales.Add($informeAud); [void]$GUI.informes.Add($informeAud)
        Gui-Lanzar @('-Auditar', '-AuditarJson', $GUI.jsonAud, '-SinPreguntas') (U 'Auditor\u00eda de seguridad') { Gui-CargarAuditoria }
    })
    $bMarc.Add_Click({
        foreach ($it in $GUI.lvSeg.Items) {
            $h = $it.Tag
            if ($h -and $h.FixId -and $h.Nivel -ne 'ok' -and $h.Seguro) { $it.Checked = $true }
        }
    })
    $bCorr.Add_Click({
        $ids = @()
        foreach ($it in $GUI.lvSeg.CheckedItems) { if ($it.Tag.FixId) { $ids += [string]$it.Tag.FixId } }
        if ($ids.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show((U 'Marc\u00e1 al menos una correcci\u00f3n en la lista.'), 'Seguridad', 'OK', 'Information'); return }
        $lista = ($GUI.lvSeg.CheckedItems | ForEach-Object { '- ' + $_.Tag.FixDesc }) -join "`n"
        $m = (U 'Se van a aplicar estas correcciones:\n\n') + $lista + (U '\n\nSe crea un punto de restauraci\u00f3n y se guardan los valores anteriores para poder deshacerlas. \u00bfContinuar?')
        if ([System.Windows.Forms.MessageBox]::Show($m, 'Corregir', 'YesNo', 'Question') -ne 'Yes') { return }
        Gui-Lanzar @('-CorregirIds', ($ids -join ','), '-HallazgosJson', $GUI.jsonAud, '-SinPreguntas') 'Aplicando correcciones'
    })
    $bInf.Add_Click({
        $f = $null
        foreach ($ri in @($GUI.informes)) { if (Test-Path -LiteralPath $ri) { $f = $ri } }
        if ($f) { Start-Process notepad.exe -ArgumentList "`"$f`"" }
        else { [void][System.Windows.Forms.MessageBox]::Show((U 'Todav\u00eda no hay un informe. Presion\u00e1 Auditar ahora.'), 'Seguridad', 'OK', 'Information') }
    })

    # =========================== Pagina APLICACIONES ===========================
    $pApp = New-Object System.Windows.Forms.TableLayoutPanel
    $pApp.Dock = 'Fill'; $pApp.ColumnCount = 1; $pApp.RowCount = 7; $pApp.Padding = New-Object System.Windows.Forms.Padding(18, 8, 18, 8)
    [void]$pApp.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    for ($ri = 0; $ri -lt 5; $ri++) { [void]$pApp.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize)) }
    [void]$pApp.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$pApp.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    $tApp = Gui-Etiqueta 'Aplicaciones' ''; $tApp.Font = $fuenteTitulo
    $pApp.Controls.Add($tApp, 0, 0)
    $cardW = Gui-Tarjeta 2
    $lblW = Gui-Etiqueta '' ''; $lblW.Margin = New-Object System.Windows.Forms.Padding(0, 8, 0, 0)
    $btnW = Gui-Boton 'Instalar winget' 'primario'; $btnW.Margin = New-Object System.Windows.Forms.Padding(12, 0, 0, 0)
    $cardW.Controls.Add($lblW, 0, 0); $cardW.Controls.Add($btnW, 1, 0)
    $GUI.lblWinget = $lblW; $GUI.btnWinget = $btnW
    $pApp.Controls.Add($cardW, 0, 1)

    # perfiles de aplicaciones
    $fPA = New-Object System.Windows.Forms.FlowLayoutPanel
    $fPA.AutoSize = $true; $fPA.Dock = 'Fill'; $fPA.WrapContents = $false
    $lblPA = Gui-Etiqueta 'Perfiles:' 'tenue'; $lblPA.Margin = New-Object System.Windows.Forms.Padding(0, 9, 10, 0)
    $fPA.Controls.Add($lblPA)
    foreach ($pf in $PerfilesApps) {
        $bp = Gui-Boton $pf.Nombre ''
        $bp.MinimumSize = New-Object System.Drawing.Size(0, 30); $bp.Name = $pf.Nombre
        $GUI.perfilesApps[$pf.Nombre] = $pf
        $bp.Add_Click({ param($s, $e) Gui-MarcarApps $GUI.perfilesApps[[string]$s.Name].Ids })
        $tt.SetToolTip($bp, $pf.Desc)
        $fPA.Controls.Add($bp)
    }
    $bNada = Gui-Boton 'Desmarcar todo' ''; $bNada.MinimumSize = New-Object System.Drawing.Size(0, 30)
    $bNada.Add_Click({ Gui-MarcarApps @() })
    $fPA.Controls.Add($bNada)
    $pApp.Controls.Add($fPA, 0, 2)

    # busqueda e IDs libres de winget
    $fBus = New-Object System.Windows.Forms.FlowLayoutPanel
    $fBus.AutoSize = $true; $fBus.Dock = 'Fill'; $fBus.WrapContents = $false
    $lblB = Gui-Etiqueta 'Buscar:' 'tenue'; $lblB.Margin = New-Object System.Windows.Forms.Padding(0, 8, 8, 0)
    $txtB = New-Object System.Windows.Forms.TextBox; $txtB.Width = 190; $txtB.Margin = New-Object System.Windows.Forms.Padding(0, 4, 18, 4)
    $lblX = Gui-Etiqueta 'Otros IDs de winget:' 'tenue'; $lblX.Margin = New-Object System.Windows.Forms.Padding(0, 8, 8, 0)
    $txtX = New-Object System.Windows.Forms.TextBox; $txtX.Width = 270; $txtX.Margin = New-Object System.Windows.Forms.Padding(0, 4, 0, 4)
    $tt.SetToolTip($txtX, (U 'IDs de winget separados por coma o espacio, por ejemplo: Git.Git, Notepad++.Notepad++'))
    $fBus.Controls.Add($lblB); $fBus.Controls.Add($txtB); $fBus.Controls.Add($lblX); $fBus.Controls.Add($txtX)
    $GUI.txtBuscar = $txtB; $GUI.txtExtra = $txtX
    $pApp.Controls.Add($fBus, 0, 3)

    # listas guardadas y exportar/importar lo instalado
    $fLis = New-Object System.Windows.Forms.FlowLayoutPanel
    $fLis.AutoSize = $true; $fLis.Dock = 'Fill'; $fLis.WrapContents = $false
    $bGL = Gui-Boton 'Guardar mi lista...' ''; $bCL = Gui-Boton 'Cargar lista...' ''
    $bEX = Gui-Boton 'Exportar instaladas...' ''; $bIM = Gui-Boton 'Importar lista...' ''
    foreach ($bb in @($bGL, $bCL, $bEX, $bIM)) { $bb.MinimumSize = New-Object System.Drawing.Size(0, 30); $fLis.Controls.Add($bb) }
    $tt.SetToolTip($bGL, (U 'Guarda las aplicaciones marcadas en un archivo de texto (un ID por l\u00ednea).'))
    $tt.SetToolTip($bCL, (U 'Marca las aplicaciones de una lista guardada.'))
    $tt.SetToolTip($bEX, (U 'Guarda todo lo que ten\u00e9s instalado (winget export). Sirve para reinstalar Windows.'))
    $tt.SetToolTip($bIM, (U 'Instala todo lo de una lista creada con Exportar instaladas (winget import).'))
    $pApp.Controls.Add($fLis, 0, 4)

    # casillas (se crean una vez; la lista se arma segun el filtro)
    foreach ($app in $CatalogoApps) {
        $ca = New-Object System.Windows.Forms.CheckBox
        $ca.Text = $app.Nombre; $ca.AutoSize = $false; $ca.Dock = 'Fill'; $ca.AutoEllipsis = $true; $ca.Tag = $app
        $ca.Margin = New-Object System.Windows.Forms.Padding(2, 1, 2, 1)
        $tt.SetToolTip($ca, ($app.Nombre + "`n" + $app.Desc))
        $ca.Add_MouseEnter({ param($s, $e) $GUI.descApp.Text = ($s.Tag.Nombre + ': ' + $s.Tag.Desc) })
        $ca.Add_CheckedChanged({ Gui-ContarApps })
        $GUI.apps[$app.Id] = $ca
    }
    $GUI.gruposApp = @($CatalogoApps | ForEach-Object { $_.Grupo } | Select-Object -Unique)
    $scrollApp = New-Object System.Windows.Forms.Panel
    $scrollApp.Dock = 'Fill'; $scrollApp.AutoScroll = $true
    $GUI.scrollApp = $scrollApp; $GUI.tblApp = $null
    $pApp.Controls.Add($scrollApp, 0, 5)

    $fa = New-Object System.Windows.Forms.FlowLayoutPanel; $fa.AutoSize = $true; $fa.Dock = 'Fill'; $fa.WrapContents = $false
    $bInst = Gui-Boton 'Instalar seleccionadas' 'primario'
    $bUpd = Gui-Boton 'Actualizar todo (winget)' ''
    $lblSel = Gui-Etiqueta ('0 ' + (U 'seleccionadas')) 'acento'; $lblSel.Margin = New-Object System.Windows.Forms.Padding(8, 10, 12, 0)
    $descApp = Gui-Etiqueta (U 'Se instalan con winget, el administrador de paquetes de Microsoft (descarga desde los sitios oficiales).') 'tenue' 420
    $descApp.Margin = New-Object System.Windows.Forms.Padding(0, 4, 0, 0)
    $fa.Controls.Add($bInst); $fa.Controls.Add($bUpd); $fa.Controls.Add($lblSel); $fa.Controls.Add($descApp)
    $GUI.descApp = $descApp; $GUI.lblSel = $lblSel
    $pApp.Controls.Add($fa, 0, 6)
    $GUI.paginas['aplicaciones'] = $pApp
    Gui-RellenarApps

    $txtB.Add_TextChanged({ Gui-RellenarApps })
    $txtX.Add_TextChanged({ Gui-ContarApps })
    $bGL.Add_Click({ Gui-GuardarListaApps })
    $bCL.Add_Click({ Gui-CargarListaApps })
    $bEX.Add_Click({ Gui-ExportarApps })
    $bIM.Add_Click({ Gui-ImportarApps })
    $btnW.Add_Click({
        $r = [System.Windows.Forms.MessageBox]::Show((U 'Se va a intentar instalar winget (Instalador de aplicaci\u00f3n de Microsoft). Si no se puede autom\u00e1ticamente, se abre Microsoft Store. \u00bfContinuar?'), 'winget', 'YesNo', 'Question')
        if ($r -eq 'Yes') { Gui-Lanzar @('-InstalarWinget', '-SinPreguntas') 'Instalando winget' { Gui-ActualizarWinget } }
    })
    $bInst.Add_Click({
        if (-not (Buscar-Winget)) {
            [void][System.Windows.Forms.MessageBox]::Show((U 'winget no est\u00e1 instalado. Presion\u00e1 primero el bot\u00f3n Instalar winget.'), 'winget', 'OK', 'Warning'); return
        }
        $extra = Gui-ParsearIds $GUI.txtExtra.Text
        if (@($extra.Invalidos).Count -gt 0) {
            [void][System.Windows.Forms.MessageBox]::Show(((U 'Estos IDs no tienen formato v\u00e1lido de winget y se ignoran:\n\n') + (@($extra.Invalidos) -join ', ')), 'winget', 'OK', 'Warning')
        }
        $todos = @(@(Gui-IdsSeleccionados) + @($extra.Validos) | Select-Object -Unique)
        if ($todos.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show((U 'Marc\u00e1 al menos una aplicaci\u00f3n.'), 'Aplicaciones', 'OK', 'Information'); return }
        $nombres = ($todos | ForEach-Object { if ($GUI.apps.ContainsKey($_)) { '- ' + $GUI.apps[$_].Tag.Nombre } else { '- ' + $_ + (U ' (ID personalizado)') } }) -join "`n"
        $m = (U 'Se van a instalar:\n\n') + $nombres + (U '\n\nPuede tardar varios minutos. \u00bfContinuar?')
        if ([System.Windows.Forms.MessageBox]::Show($m, 'Instalar', 'YesNo', 'Question') -ne 'Yes') { return }
        if (-not (Gui-ConfirmarPrechequeo)) { return }
        Gui-Lanzar @('-InstalarApps', ($todos -join ','), '-SinPreguntas') (U 'Instalando aplicaciones')
    })
    $bUpd.Add_Click({
        if (-not (Buscar-Winget)) { [void][System.Windows.Forms.MessageBox]::Show((U 'winget no est\u00e1 instalado. Presion\u00e1 primero el bot\u00f3n Instalar winget.'), 'winget', 'OK', 'Warning'); return }
        if ([System.Windows.Forms.MessageBox]::Show((U 'Se van a actualizar todas las aplicaciones que winget pueda actualizar. \u00bfContinuar?'), 'Actualizar', 'YesNo', 'Question') -ne 'Yes') { return }
        if (-not (Gui-ConfirmarPrechequeo)) { return }
        Gui-Lanzar @('-ActualizarApps', '-SinPreguntas') (U 'Actualizando aplicaciones')
    })

    # =========================== Pagina DNS PRIVADO ===========================
    $pDns = New-Object System.Windows.Forms.TableLayoutPanel
    $pDns.Dock = 'Fill'; $pDns.ColumnCount = 1; $pDns.RowCount = 7; $pDns.Padding = New-Object System.Windows.Forms.Padding(18, 8, 18, 8)
    [void]$pDns.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    for ($ri = 0; $ri -lt 6; $ri++) { [void]$pDns.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize)) }
    [void]$pDns.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    $tDns = Gui-Etiqueta 'DNS privado' ''; $tDns.Font = $fuenteTitulo
    $pDns.Controls.Add($tDns, 0, 0)
    $iDns = Gui-Etiqueta (U 'Cambia el DNS de tus conexiones activas por uno gratuito que bloquea anuncios, rastreadores y sitios maliciosos en todos los programas y navegadores. Funciona por dominio: no reemplaza a un bloqueador como uBlock ni a un antivirus, y no es una VPN. Se puede deshacer cuando quieras.') 'tenue' 780
    $iDns.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $pDns.Controls.Add($iDns, 0, 1)
    $cardDA = Gui-Tarjeta 2
    $lblDA = Gui-Etiqueta '' ''
    $bDA = Gui-Boton 'Actualizar' ''; $bDA.MinimumSize = New-Object System.Drawing.Size(0, 30); $bDA.Margin = New-Object System.Windows.Forms.Padding(12, 0, 0, 0)
    $cardDA.Controls.Add($lblDA, 0, 0); $cardDA.Controls.Add($bDA, 1, 0)
    $GUI.lblDnsActual = $lblDA
    $pDns.Controls.Add($cardDA, 0, 3)
    $tblDP = New-Object System.Windows.Forms.TableLayoutPanel
    $tblDP.Dock = 'Fill'; $tblDP.AutoSize = $true; $tblDP.ColumnCount = 1
    [void]$tblDP.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    $GUI.dnsRadios = @{}
    foreach ($pv in $ProveedoresDns) {
        $card = Gui-Tarjeta 2
        $rb = New-Object System.Windows.Forms.RadioButton
        $rb.Text = $pv.Nombre; $rb.AutoSize = $true; $rb.Tag = $pv; $rb.Font = $GUI.fuenteNeg; $rb.Name = $pv.Id
        $rb.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 2)
        $desc = Gui-Etiqueta $pv.Desc 'tenue' 560; $desc.Margin = New-Object System.Windows.Forms.Padding(20, 0, 0, 0)
        $chip = Gui-Etiqueta (('IPv4: ') + (@($pv.V4) -join '  /  ') + "`n" + 'IPv6: ' + (@($pv.V6) -join '  /  ')) 'tenue' 250
        $chip.TextAlign = 'TopRight'; $chip.Margin = New-Object System.Windows.Forms.Padding(12, 0, 0, 0)
        $card.Controls.Add($rb, 0, 0); $card.Controls.Add($desc, 0, 1); $card.Controls.Add($chip, 1, 0); $card.SetRowSpan($chip, 2)
        $rb.Add_CheckedChanged({
            param($s, $e)
            if ($s.Checked) { foreach ($k in @($GUI.dnsRadios.Keys)) { if ($GUI.dnsRadios[$k] -ne $s) { $GUI.dnsRadios[$k].Checked = $false } } }
        })
        $tblDP.Controls.Add($card)
        $GUI.dnsRadios[$pv.Id] = $rb
    }
    $GUI.dnsRadios[@($ProveedoresDns)[0].Id].Checked = $true
    $pDns.Controls.Add($tblDP, 0, 4)
    $chkDoh = New-Object System.Windows.Forms.CheckBox
    $chkDoh.AutoSize = $true; $chkDoh.Margin = New-Object System.Windows.Forms.Padding(2, 4, 0, 8)
    if (Soporta-Doh) { $chkDoh.Checked = $true; $chkDoh.Text = (U 'Usar DNS cifrado (DoH) para que tu proveedor de internet no vea las consultas') }
    else { $chkDoh.Checked = $false; $chkDoh.Enabled = $false; $chkDoh.Text = (U 'DNS cifrado (DoH): no disponible en este Windows (solo Windows 11); se usa DNS normal') }
    $GUI.chkDoh = $chkDoh
    $pDns.Controls.Add($chkDoh, 0, 5)
    $fDns = New-Object System.Windows.Forms.FlowLayoutPanel; $fDns.AutoSize = $true; $fDns.Dock = 'Fill'; $fDns.WrapContents = $false
    $bDP = Gui-Boton (U 'Probar bloqueo') ''
    $bDAp = Gui-Boton 'Aplicar' 'primario'
    $bDAu = Gui-Boton (U 'Volver a autom\u00e1tico') ''
    $tt.SetToolTip($bDP, (U 'Consulta dominios de publicidad conocidos al DNS elegido para ver si los bloquea. No cambia nada.'))
    $tt.SetToolTip($bDAp, (U 'Cambia el DNS de tus conexiones activas (guarda el anterior para poder volver).'))
    $tt.SetToolTip($bDAu, (U 'Deja el DNS de tus conexiones en autom\u00e1tico (el que da tu router o proveedor).'))
    $fDns.Controls.Add($bDAp); $fDns.Controls.Add($bDP); $fDns.Controls.Add($bDAu)
    $pDns.Controls.Add($fDns, 0, 2)
    $GUI.paginas['dns'] = $pDns

    $bDA.Add_Click({ Gui-ActualizarDns })
    $bDP.Add_Click({
        $id = Gui-DnsSeleccionado
        if ($id) { Gui-Lanzar @('-ProbarDns', $id, '-SinPreguntas') (U 'Probando el bloqueo') }
    })
    $bDAp.Add_Click({
        $id = Gui-DnsSeleccionado
        if (-not $id) { return }
        $pv = $GUI.dnsRadios[$id].Tag
        $m = (U 'Se va a cambiar el DNS de tus conexiones activas (Wi-Fi o Ethernet) a ') + $pv.Nombre + (U '.\n\nSi us\u00e1s una VPN o una red de trabajo o escuela con DNS propio, puede afectar el acceso. Se guarda el DNS anterior y pod\u00e9s volver a autom\u00e1tico o usar Restaurar.\n\n\u00bfContinuar?')
        if ([System.Windows.Forms.MessageBox]::Show($m, 'DNS privado', 'YesNo', 'Question') -ne 'Yes') { return }
        $flags = @('-DnsProveedor', $id)
        if ($GUI.chkDoh.Checked) { $flags += '-DnsCifrado' }
        $flags += '-SinPreguntas'
        Gui-Lanzar $flags (U 'Aplicando DNS privado') { Gui-ActualizarDns }
    })
    $bDAu.Add_Click({
        $m = (U 'Las conexiones activas vuelven a usar el DNS autom\u00e1tico (el de tu router o proveedor). \u00bfContinuar?')
        if ([System.Windows.Forms.MessageBox]::Show($m, 'DNS privado', 'YesNo', 'Question') -ne 'Yes') { return }
        Gui-Lanzar @('-DnsAutomatico', '-SinPreguntas') (U 'Volviendo a DNS autom\u00e1tico') { Gui-ActualizarDns }
    })

    # =========================== Pagina REPARAR ===========================
    $pRep = New-Object System.Windows.Forms.TableLayoutPanel
    $pRep.Dock = 'Fill'; $pRep.ColumnCount = 1; $pRep.RowCount = 3; $pRep.Padding = New-Object System.Windows.Forms.Padding(18, 8, 18, 8)
    [void]$pRep.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$pRep.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pRep.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pRep.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    $tRep = Gui-Etiqueta 'Reparar y utilidades' ''; $tRep.Font = $fuenteTitulo
    $pRep.Controls.Add($tRep, 0, 0)
    $iRep = Gui-Etiqueta (U 'Arreglos comunes de Windows y dos informes de solo lectura. Cada reparaci\u00f3n explica qu\u00e9 hace y pide confirmaci\u00f3n antes de empezar.') 'tenue' 780
    $iRep.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $pRep.Controls.Add($iRep, 0, 1)
    $scrollRep = New-Object System.Windows.Forms.Panel
    $scrollRep.Dock = 'Fill'; $scrollRep.AutoScroll = $true
    $tblRep = New-Object System.Windows.Forms.TableLayoutPanel
    $tblRep.Dock = 'Top'; $tblRep.AutoSize = $true; $tblRep.ColumnCount = 1
    [void]$tblRep.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    foreach ($rp in $CatalogoReparaciones) {
        $cardR = Gui-Tarjeta 2
        $nmR = Gui-Etiqueta $rp.Texto ''; $nmR.Font = $GUI.fuenteNeg; $nmR.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 2)
        $dsR = Gui-Etiqueta $rp.Desc 'tenue' 600
        $btR = Gui-Boton $rp.Boton ''; $btR.Name = $rp.Id; $btR.MinimumSize = New-Object System.Drawing.Size(120, 32); $btR.Margin = New-Object System.Windows.Forms.Padding(12, 0, 0, 0)
        $btR.Add_Click({ param($s, $e) Gui-EjecutarReparacion ([string]$s.Name) })
        $cardR.Controls.Add($nmR, 0, 0); $cardR.Controls.Add($dsR, 0, 1); $cardR.Controls.Add($btR, 1, 0); $cardR.SetRowSpan($btR, 2)
        $tblRep.Controls.Add($cardR)
    }
    $scrollRep.Controls.Add($tblRep)
    $pRep.Controls.Add($scrollRep, 0, 2)
    $GUI.paginas['reparar'] = $pRep

    # =========================== Pagina RESPALDO ===========================
    $pRes = New-Object System.Windows.Forms.TableLayoutPanel
    $pRes.Dock = 'Fill'; $pRes.ColumnCount = 1; $pRes.RowCount = 6; $pRes.Padding = New-Object System.Windows.Forms.Padding(18, 8, 18, 8)
    [void]$pRes.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    for ($ri = 0; $ri -lt 5; $ri++) { [void]$pRes.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize)) }
    [void]$pRes.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    $tRes = Gui-Etiqueta 'Respaldo antes de formatear' ''; $tRes.Font = $fuenteTitulo
    $pRes.Controls.Add($tRes, 0, 0)
    $iRes = Gui-Etiqueta (U 'Copia tus carpetas personales y datos \u00fatiles a otro disco o pendrive antes de reinstalar Windows. Para reinstalar tus programas, us\u00e1 Exportar instaladas en la pesta\u00f1a Aplicaciones o marc\u00e1 la lista de programas.') 'tenue' 780
    $iRes.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $pRes.Controls.Add($iRes, 0, 1)
    $fDest = New-Object System.Windows.Forms.FlowLayoutPanel
    $fDest.AutoSize = $true; $fDest.Dock = 'Fill'; $fDest.WrapContents = $false
    $lDest = Gui-Etiqueta 'Guardar en:' 'tenue'; $lDest.Margin = New-Object System.Windows.Forms.Padding(0, 8, 8, 0)
    $txtD = New-Object System.Windows.Forms.TextBox; $txtD.Width = 430; $txtD.Margin = New-Object System.Windows.Forms.Padding(0, 4, 8, 4)
    $bElegir = Gui-Boton 'Elegir carpeta...' ''; $bElegir.MinimumSize = New-Object System.Drawing.Size(0, 30)
    $fDest.Controls.Add($lDest); $fDest.Controls.Add($txtD); $fDest.Controls.Add($bElegir)
    $GUI.txtRespDestino = $txtD
    $pRes.Controls.Add($fDest, 0, 2)
    $cardI = Gui-Tarjeta 1
    $gridI = New-Object System.Windows.Forms.TableLayoutPanel
    $gridI.Tag = 'tarjeta'; $gridI.Dock = 'Fill'; $gridI.AutoSize = $true; $gridI.ColumnCount = 2
    $gridI.RowCount = [int][math]::Ceiling(@($ItemsRespaldo).Count / 2)
    for ($ci = 0; $ci -lt 2; $ci++) { [void]$gridI.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 50)) }
    for ($ri = 0; $ri -lt $gridI.RowCount; $ri++) { [void]$gridI.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Absolute, 30)) }
    $nI = 0
    foreach ($ir in $ItemsRespaldo) {
        $cI = New-Object System.Windows.Forms.CheckBox
        $cI.Text = $ir.Texto; $cI.AutoSize = $false; $cI.Dock = 'Fill'; $cI.AutoEllipsis = $true; $cI.Checked = [bool]$ir.Default; $cI.Tag = $ir
        $cI.Margin = New-Object System.Windows.Forms.Padding(2, 1, 2, 1)
        $tt.SetToolTip($cI, ($ir.Texto + "`n" + $ir.Desc))
        $gridI.Controls.Add($cI, ($nI % 2), [int][math]::Floor($nI / 2))
        $GUI.checksResp[$ir.Id] = $cI
        $nI++
    }
    $cardI.Controls.Add($gridI, 0, 0)
    $pRes.Controls.Add($cardI, 0, 3)
    $fRes = New-Object System.Windows.Forms.FlowLayoutPanel
    $fRes.AutoSize = $true; $fRes.Dock = 'Fill'; $fRes.WrapContents = $false
    $bCalc = Gui-Boton (U 'Calcular tama\u00f1os') ''
    $bCopia = Gui-Boton 'Copiar respaldo' 'primario'
    $nota = Gui-Etiqueta (U 'No guardes el respaldo en el mismo disco que Windows: al formatear se perder\u00eda.') 'aviso' 360
    $nota.Margin = New-Object System.Windows.Forms.Padding(8, 8, 0, 0)
    $fRes.Controls.Add($bCopia); $fRes.Controls.Add($bCalc); $fRes.Controls.Add($nota)
    $pRes.Controls.Add($fRes, 0, 4)
    $GUI.paginas['respaldo'] = $pRes

    $bElegir.Add_Click({
        $fd = New-Object System.Windows.Forms.FolderBrowserDialog
        $fd.Description = (U 'Eleg\u00ed la carpeta donde guardar el respaldo (otro disco o un pendrive).')
        if ($fd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $GUI.txtRespDestino.Text = $fd.SelectedPath }
    })
    $bCalc.Add_Click({
        $ids = @(Gui-IdsRespaldo)
        if ($ids.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show((U 'Marc\u00e1 al menos una cosa para copiar.'), 'Respaldo', 'OK', 'Information'); return }
        $flags = @('-RespaldoTamanos', '-RespaldoItems', ($ids -join ','))
        $dd = $GUI.txtRespDestino.Text.Trim()
        if ($dd) { $flags += @('-RespaldoDestino', $dd) }
        $flags += '-SinPreguntas'
        Gui-Lanzar $flags (U 'Calculando tama\u00f1os')
    })
    $bCopia.Add_Click({
        $ids = @(Gui-IdsRespaldo)
        $dd = $GUI.txtRespDestino.Text.Trim()
        if ($ids.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show((U 'Marc\u00e1 al menos una cosa para copiar.'), 'Respaldo', 'OK', 'Information'); return }
        if (-not $dd) { [void][System.Windows.Forms.MessageBox]::Show((U 'Eleg\u00ed primero la carpeta de destino (otro disco o un pendrive).'), 'Respaldo', 'OK', 'Information'); return }
        $nombres = ($ids | ForEach-Object { '- ' + $GUI.checksResp[$_].Tag.Texto }) -join "`n"
        $m = (U 'Se va a copiar a:\n') + $dd + "`n`n" + $nombres + (U '\n\nPuede tardar bastante seg\u00fan el tama\u00f1o. \u00bfContinuar?')
        if ([System.Windows.Forms.MessageBox]::Show($m, 'Respaldo', 'YesNo', 'Question') -ne 'Yes') { return }
        if ($ids -contains 'wifi') {
            $w = (U 'Las claves Wi-Fi se guardan en TEXTO CLARO dentro del respaldo. Guardalo en un lugar seguro y no lo compartas. \u00bfSeguir?')
            if ([System.Windows.Forms.MessageBox]::Show($w, 'Wi-Fi', 'YesNo', 'Warning') -ne 'Yes') { return }
        }
        Gui-Lanzar @('-RespaldoDestino', $dd, '-RespaldoItems', ($ids -join ','), '-SinPreguntas') (U 'Copiando el respaldo')
    })

    # =========================== Pagina INICIO ===========================
    $pIni = New-Object System.Windows.Forms.TableLayoutPanel
    $pIni.Dock = 'Fill'; $pIni.ColumnCount = 1; $pIni.RowCount = 4; $pIni.Padding = New-Object System.Windows.Forms.Padding(18, 8, 18, 8)
    [void]$pIni.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$pIni.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pIni.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    [void]$pIni.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    [void]$pIni.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize))
    $tIni = Gui-Etiqueta 'Programas de inicio' ''; $tIni.Font = $fuenteTitulo
    $pIni.Controls.Add($tIni, 0, 0)
    $dIni = Gui-Etiqueta (U 'Programas que arrancan con Windows. Marcado = se inicia. Desmarc\u00e1 los que no necesites y presion\u00e1 Aplicar (no se desinstalan: pod\u00e9s volver a activarlos).') 'tenue' 760
    $dIni.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $pIni.Controls.Add($dIni, 0, 1)
    $lvI = New-Object System.Windows.Forms.ListView
    $lvI.View = 'Details'; $lvI.CheckBoxes = $true; $lvI.FullRowSelect = $true; $lvI.GridLines = $false; $lvI.Dock = 'Fill'
    $lvI.MinimumSize = New-Object System.Drawing.Size(0, 150)
    $lvI.Add_Resize({ param($s, $e) Gui-AjustarColumnas $s @(240, 150, 0) })
    [void]$lvI.Columns.Add('Programa', 240); [void]$lvI.Columns.Add('Origen', 150); [void]$lvI.Columns.Add('Comando', 470)
    $pIni.Controls.Add($lvI, 0, 2)
    $GUI.lvIni = $lvI
    $fi = New-Object System.Windows.Forms.FlowLayoutPanel; $fi.AutoSize = $true; $fi.Dock = 'Fill'
    $bApl = Gui-Boton 'Aplicar cambios' 'primario'
    $bRec = Gui-Boton 'Recargar' ''
    $fi.Controls.Add($bApl); $fi.Controls.Add($bRec)
    $pIni.Controls.Add($fi, 0, 3)
    $GUI.paginas['inicio'] = $pIni

    $lvI.Add_ItemCheck({
        param($s, $e)
        if ($GUI.cargando) { return }
        $i = $s.Items[$e.Index].Tag
        if ($i -and $i.Nombre -match 'SecurityHealth|Windows Defender|WindowsDefender') { $e.NewValue = $e.CurrentValue }
    })
    $bRec.Add_Click({ Gui-CargarInicio })
    $bApl.Add_Click({
        $cambios = 0
        try {
            Recargar-Estado
            foreach ($it in $GUI.lvIni.Items) {
                $i = $it.Tag
                $deberiaEstarActivo = $it.Checked
                if ($deberiaEstarActivo -eq (-not $i.Desactivado)) { continue }
                try {
                    Cambiar-Inicio $i (-not $deberiaEstarActivo)
                    $cambios++
                    if ($deberiaEstarActivo) { Gui-Log ('[ok] Activado al iniciar: ' + $i.Nombre) } else { Gui-Log ('[ok] Desactivado al iniciar: ' + $i.Nombre) }
                } catch { Gui-Log ("[error] " + $i.Nombre + ": " + $_.Exception.Message) 'Red' }
            }
            Guardar-Estado
        } catch { Gui-Log "[error] $($_.Exception.Message)" 'Red' }
        if ($cambios -gt 0) { $GUI.actividad = $true }
        if ($cambios -eq 0) { Gui-Log (U 'No hay cambios para aplicar en los programas de inicio.') 'DarkGray' }
        Gui-CargarInicio
    })

    # =========================== Pagina INFORME ===========================
    $pInf = New-Object System.Windows.Forms.TableLayoutPanel
    $pInf.Dock = 'Fill'; $pInf.ColumnCount = 1; $pInf.RowCount = 5; $pInf.Padding = New-Object System.Windows.Forms.Padding(18, 8, 18, 8)
    [void]$pInf.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    for ($ri = 0; $ri -lt 4; $ri++) { [void]$pInf.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::AutoSize)) }
    [void]$pInf.RowStyles.Add([System.Windows.Forms.RowStyle]::new([System.Windows.Forms.SizeType]::Percent, 100))
    $tInf = Gui-Etiqueta 'Informe' ''; $tInf.Font = $fuenteTitulo
    $pInf.Controls.Add($tInf, 0, 0)
    $lblRef = Gui-Etiqueta (U 'Presion\u00e1 Actualizar informe para medir la RAM, los procesos y el arranque, y compararlos con tu primera optimizaci\u00f3n.') 'tenue' 760
    $lblRef.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $pInf.Controls.Add($lblRef, 0, 2)
    $GUI.lblRef = $lblRef
    $fSt = New-Object System.Windows.Forms.FlowLayoutPanel; $fSt.AutoSize = $true; $fSt.Dock = 'Fill'
    $GUI.stRam = Gui-Stat 'RAM en uso' 'acento'
    $GUI.stProc = Gui-Stat 'Procesos' 'acento'
    $GUI.stArr = Gui-Stat (U '\u00daltimo arranque') 'acento'
    $GUI.stLibre = Gui-Stat 'Espacio libre' 'acento'
    foreach ($st in @($GUI.stRam, $GUI.stProc, $GUI.stArr, $GUI.stLibre)) { $fSt.Controls.Add($st.Panel) }
    $pInf.Controls.Add($fSt, 0, 3)
    $lvR = New-Object System.Windows.Forms.ListView
    $lvR.View = 'Details'; $lvR.FullRowSelect = $true; $lvR.GridLines = $false; $lvR.Dock = 'Fill'
    $lvR.MinimumSize = New-Object System.Drawing.Size(0, 150)
    $lvR.Add_Resize({ param($s, $e) Gui-AjustarColumnas $s @(0, 110, 160) })
    [void]$lvR.Columns.Add('Proceso (agrupado)', 320); [void]$lvR.Columns.Add('Instancias', 110); [void]$lvR.Columns.Add('RAM aprox. (MB)', 150)
    $pInf.Controls.Add($lvR, 0, 4)
    $GUI.lvRam = $lvR
    $fr = New-Object System.Windows.Forms.FlowLayoutPanel; $fr.AutoSize = $true; $fr.Dock = 'Fill'
    $bAct = Gui-Boton 'Actualizar informe' 'primario'
    $fr.Controls.Add($bAct)
    $bBat = $null
    if ($equipo.Portatil) { $bBat = Gui-Boton (U 'Informe de bater\u00eda') ''; $fr.Controls.Add($bBat) }
    $pInf.Controls.Add($fr, 0, 1)
    $GUI.paginas['informe'] = $pInf
    $bAct.Add_Click({ Gui-Informe })
    if ($bBat) { $bBat.Add_Click({ Gui-InformeBateria }) }

    foreach ($k in $GUI.paginas.Keys) { $p = $GUI.paginas[$k]; $p.Dock = 'Fill'; $pag.Controls.Add($p) }

    $form.Add_Shown({
        try { $g0 = $GUI.form.CreateGraphics(); $GUI.escala = [math]::Max(1.0, $g0.DpiX / 96.0); $g0.Dispose() } catch {}
        try { $GUI.split.Panel1MinSize = 300; $GUI.split.Panel2MinSize = 90; $GUI.split.SplitterDistance = [math]::Max(300, $GUI.split.Height - 160) } catch {}
        Gui-AjustarColumnas $GUI.lvSeg @(110, 0, 270); Gui-AjustarColumnas $GUI.lvIni @(240, 150, 0); Gui-AjustarColumnas $GUI.lvRam @(0, 110, 160)
        try { Gui-AplicarTodo } catch { Gui-Log ('[aviso] Tema: ' + $_.Exception.Message) 'Yellow' }
        try { Gui-ActualizarWinget } catch {}
        try { Gui-CargarInicio } catch {}
        try { Gui-ActualizarDns } catch {}
        if (-not $CapturarPantallas) { try { Gui-RevisarVersion } catch {} }
        Gui-IrA 'optimizar'
        $GUI.timerTema.Start()
        Gui-Log (U 'Listo. Eleg\u00ed opciones y presion\u00e1 Simular para ver qu\u00e9 har\u00eda (no cambia nada) o Ejecutar para aplicarlas.') 'Cyan'
        if ($CapturarPantallas) {
            try { Gui-Capturar $CapturarPantallas } catch { Gui-Log ('[error] captura: ' + $_.Exception.Message) 'Red' }
            finally { $GUI.form.Close() }
        }
    })

    # el tema inicial se aplica antes de mostrar, para que no parpadee
    $GUI.actual = 'optimizar'
    Gui-Tintar $form
    Gui-EstiloNav
    foreach ($k in $GUI.paginas.Keys) { $GUI.paginas[$k].Visible = ($k -eq 'optimizar') }
    [void]$form.ShowDialog()
    try { $timer.Stop(); $timerTema.Stop() } catch {}
    return $true
}

# ---------- Registro de la sesion (opcional: solo se crea un archivo si lo pedis) ----------
function Escribir-Registro([string]$destino, [string]$textoSesion, $rutasInforme) {
    $t = New-Object System.Collections.ArrayList
    [void]$t.Add("REGISTRO DE SESION - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm') - $nombreSO build $($ver.Build) - v$ScriptVersion")
    [void]$t.Add('')
    if ($textoSesion) { [void]$t.Add($textoSesion) }
    foreach ($ri in @($rutasInforme)) {
        if ($ri -and (Test-Path -LiteralPath $ri)) {
            [void]$t.Add(''); [void]$t.Add('===== AUDITORIA DE SEGURIDAD (informe completo e inventario) =====')
            [void]$t.Add((Get-Content -LiteralPath $ri -Raw -Encoding UTF8))
        }
    }
    Set-Content -LiteralPath $destino -Value $t -Encoding UTF8
}

function Ruta-Escritorio {
    $d = [Environment]::GetFolderPath('Desktop')
    if (-not $d) { $d = Join-Path $env:USERPROFILE 'Desktop' }
    return $d
}

function Limpiar-Temporales($rutas) {
    foreach ($r in @($rutas)) { if ($r) { try { Remove-Item -LiteralPath $r -Force -ErrorAction SilentlyContinue } catch {} } }
}

# Menu de texto / linea de comandos: al terminar pregunta si queres guardar el registro
function Finalizar-Sesion {
    try { Stop-Transcript | Out-Null } catch {}
    $hayLog = (Test-Path -LiteralPath $RutaSesionTemp)
    $hayInforme = (Test-Path -LiteralPath $RutaInformeTemp)
    if ($hayLog -or $hayInforme) {
        $destino = $null
        if ($GuardarRegistro) { $destino = $GuardarRegistro }
        elseif (-not $SinPreguntas) {
            Write-Host ""
            if (Preguntar-SN "Queres guardar un registro de esta sesion en el Escritorio?" $false) {
                $destino = Join-Path (Ruta-Escritorio) ("optimizador_registro_{0}.txt" -f (Get-Date -Format 'yyyyMMdd_HHmm'))
            }
        }
        if ($destino) {
            try {
                $texto = ''
                if ($hayLog) { $texto = Get-Content -LiteralPath $RutaSesionTemp -Raw }
                Escribir-Registro $destino $texto @($RutaInformeTemp)
                Write-Host "  Registro guardado en: $destino" -ForegroundColor Green
            } catch { Write-Host "  [aviso] No se pudo guardar el registro: $($_.Exception.Message)" -ForegroundColor Yellow }
        }
    }
    Limpiar-Temporales @($RutaSesionTemp, $RutaInformeTemp)
}

# ---------- Verificaciones ----------
$esAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $esAdmin) {
    Write-Host "Abri PowerShell como administrador y volve a ejecutar el script." -ForegroundColor Red
    return
}

$ver = [Environment]::OSVersion.Version
if ($ver.Major -ne 10) {
    Write-Host "Este script es para Windows 10 u 11. Cancelado." -ForegroundColor Red
    return
}
$esWin11 = ($ver.Build -ge 22000)
if ($esWin11) { $nombreSO = 'Windows 11' } else { $nombreSO = 'Windows 10' }
Write-Host "Sistema detectado: $nombreSO (build $($ver.Build))"

# PCs de empresa o escuela: las politicas de TI pueden chocar con estos cambios
if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
    Write-Host "Esta PC pertenece a un dominio (empresa/escuela). Las politicas de TI pueden entrar en conflicto." -ForegroundColor Yellow
    if (-not (Preguntar-SN "Continuar igual?" $true)) { return }
}

$equipo = Obtener-Equipo
$tipoDisco = $equipo.Disco
if ($equipo.Portatil) { $tipoEquipo = 'Portatil' } else { $tipoEquipo = 'Escritorio' }
Cargar-Estado

$sugerencias = @()
if ($tipoDisco -eq 'HDD') { $sugerencias += "Disco mecanico (HDD): te conviene la 5 (indexacion) y la 10 (desfragmentar)." }
if ($equipo.RamGB -gt 0 -and $equipo.RamGB -le 4) { $sugerencias += "Poca RAM ($($equipo.RamGB) GB): la 2, la 9 (programas de inicio) y la 14 ayudan mucho." }
if ($equipo.Portatil) { $sugerencias += "Portatil: la opcion 6 gasta mas bateria; usala con el cargador." }
if ($esWin11) { $sugerencias += "Windows 11: la opcion 2 tambien desactiva Widgets, Chat y Copilot." }
else { $sugerencias += "Windows 10: asegurate de tener las actualizaciones de seguridad extendidas (ESU)." }

$sugerencias += "Auditoria de seguridad: opcion A (solo lee; despues te ofrece corregir lo que encuentre)."

# Ejecuta una seleccion de opciones. La usan el menu de texto y los procesos que lanza la ventana grafica.
function Ejecutar-Seleccion($o) {
    $Cuenta.ok = 0; $Cuenta.error = 0; $Cuenta.aviso = 0; $Cuenta.punto = $false
    $Simular = [bool]$o.Simular
    $Optimizar = [bool]$o.Optimizar
    $QuitarXbox = [bool]$o.QuitarXbox
    $DesactivarHibernacion = [bool]$o.DesactivarHibernacion
    $DesactivarIndexacion = [bool]$o.DesactivarIndexacion
    $MaxRendimiento = [bool]$o.MaxRendimiento
    $ReducirDefender = [bool]$o.ReducirDefender
    $PoliticaActualizaciones = [bool]$o.PoliticaActualizaciones
    $GestorInicio = [bool]$o.GestorInicio
    $OptimizarDisco = [bool]$o.OptimizarDisco
    $LimpiezaProfunda = [bool]$o.LimpiezaProfunda
    $Mantenimiento = [bool]$o.Mantenimiento
    $SeguridadExtra = [bool]$o.SeguridadExtra
    $AhorroRam = [bool]$o.AhorroRam
    $DesactivarOneDrive = [bool]$o.DesactivarOneDrive
    $Informe = [bool]$o.Informe
    $Restaurar = [bool]$o.Restaurar
    $Auditar = [bool]$o.Auditar
    $CorregirSeguridad = [bool]$o.CorregirSeguridad
    $InstalarWinget = [bool]$o.InstalarWinget
    $ActualizarApps = [bool]$o.ActualizarApps
    $SinPreguntas = [bool]$o.SinPreguntas
    $ConfirmarOneDrive = [bool]$o.ConfirmarOneDrive
    $InstalarApps = [string]$o.InstalarApps
    $CorregirIds = [string]$o.CorregirIds
    $AuditarJson = [string]$o.AuditarJson
    $HallazgosJson = [string]$o.HallazgosJson
    $ExportarApps = [string]$o.ExportarApps
    $ImportarApps = [string]$o.ImportarApps
    $DnsProveedor = [string]$o.DnsProveedor
    $ProbarDns = [string]$o.ProbarDns
    $Reparar = [string]$o.Reparar
    $RestaurarIds = [string]$o.RestaurarIds
    $RespaldoDestino = [string]$o.RespaldoDestino
    $RespaldoItems = [string]$o.RespaldoItems
    $RespaldoTamanos = [bool]$o.RespaldoTamanos
    $DnsCifrado = [bool]$o.DnsCifrado
    $DnsAutomatico = [bool]$o.DnsAutomatico
    $usarMenu = [bool]$o.UsarMenu

$extras = $QuitarXbox -or $DesactivarHibernacion -or $DesactivarIndexacion -or $MaxRendimiento -or $ReducirDefender -or
          $PoliticaActualizaciones -or $GestorInicio -or $OptimizarDisco -or $LimpiezaProfunda -or $Mantenimiento -or $SeguridadExtra -or
          $AhorroRam -or $DesactivarOneDrive
$otrosModos = [bool]($Restaurar -or $Informe -or $Auditar -or $CorregirSeguridad -or $InstalarWinget -or $ActualizarApps -or $InstalarApps -or $CorregirIds -or $ExportarApps -or $ImportarApps -or $DnsProveedor -or $DnsAutomatico -or $ProbarDns -or $Reparar -or $RestaurarIds -or $RespaldoDestino -or $RespaldoTamanos)
if ($null -ne $o.Recomendado) { $recomendado = [bool]$o.Recomendado }
else { $recomendado = [bool]$Optimizar -or (-not $extras -and -not $otrosModos) }
$haceCambios = $recomendado -or $extras -or [bool]$CorregirSeguridad -or [bool]$CorregirIds
$haceAuditoria = [bool]$Auditar -or [bool]$CorregirSeguridad
$hacerApps = $recomendado; $hacerServicios = $recomendado; $hacerPrivacidad = $recomendado; $hacerLimpieza = $recomendado

# La transcripcion va a la carpeta temporal; solo se guarda si lo pedis al terminar.
if (-not $SinPreguntas -or $GuardarRegistro) { try { Start-Transcript -Path $RutaSesionTemp -Append | Out-Null } catch {} }

if (-not $Simular -and -not $usarMenu -and -not $SinPreguntas -and $haceCambios) {
    Write-Host "Se van a aplicar cambios al sistema. Antes se crea un punto de restauracion." -ForegroundColor Yellow
    if (-not (Preguntar-SN "Continuar?" $false)) {
        try { Stop-Transcript | Out-Null } catch {}
        return
    }
}

$libreAntes = (Get-PSDrive -Name $unidad).Free
if ($haceCambios) { Write-Host "Midiendo el estado actual..." -ForegroundColor DarkGray; $antes = Medir }

if ($Informe) { Titulo "Informe del equipo"; Mostrar-Comparacion (Medir) $Estado.base 'primera optimizacion'; Mostrar-TopRam }
if ($Restaurar) { Restaurar-Cambios }
if ($RestaurarIds) { Restaurar-Cambios @($RestaurarIds -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

# ---------- Punto de restauracion ----------
if ($haceCambios) {
    if (-not (Crear-PuntoRestauracion)) {
        try { Stop-Transcript | Out-Null } catch {}
        return
    }
    # La primera optimizacion queda guardada como referencia para el informe (opcion I)
    if ($recomendado -and -not $Simular -and -not $Estado.base) { $Estado.base = $antes }
}

# ---------- Apps preinstaladas ----------
if ($hacerApps -or $QuitarXbox) {
    Titulo "Apps preinstaladas innecesarias"
    $apps = @()
    if ($hacerApps) { $apps += $appsBase; if ($esWin11) { $apps += $appsWin11 } }
    if ($QuitarXbox) { $apps += $appsXbox }

    Write-Host "  Buscando apps instaladas (puede tardar un poco)..." -ForegroundColor DarkGray
    $instalados = @()
    try { $instalados = @(Get-AppxPackage -AllUsers) }
    catch { Write-Host "  [aviso] No se pudo leer la lista de apps instaladas: $($_.Exception.Message)" -ForegroundColor Yellow }
    $provisionadas = @()
    try { $provisionadas = @(Get-AppxProvisionedPackage -Online) }
    catch { Write-Host "  [aviso] No se pudo leer la lista de apps base: $($_.Exception.Message)" -ForegroundColor Yellow }

    $objetivos = New-Object System.Collections.ArrayList
    foreach ($pkg in $instalados) {
        if ($pkg.NonRemovable) { continue }
        foreach ($pat in $apps) { if ($pkg.Name -like $pat) { [void]$objetivos.Add($pkg); break } }
    }

    foreach ($pkg in $objetivos) {
        if ($Simular) { Write-Host "  [simulado] App: $($pkg.Name)" -ForegroundColor DarkGray; continue }
        # Primero para todos los usuarios; si falla, solo para el usuario actual
        try { Remove-AppxPackage -Package $pkg.PackageFullName -AllUsers -ErrorAction Stop }
        catch { try { Remove-AppxPackage -Package $pkg.PackageFullName -ErrorAction Stop } catch {} }
    }
    foreach ($pp in $provisionadas) {
        foreach ($pat in $apps) {
            if ($pp.DisplayName -like $pat) {
                if ($Simular) { Write-Host "  [simulado] Imagen base: $($pp.DisplayName)" -ForegroundColor DarkGray }
                else {
                    try { Remove-AppxProvisionedPackage -Online -PackageName $pp.PackageName -ErrorAction Stop | Out-Null; $Cuenta.ok++; Write-Host "  [ok] Imagen base: $($pp.DisplayName)" -ForegroundColor Green }
                    catch { $Cuenta.aviso++; Write-Host "  [aviso] Imagen base: $($pp.DisplayName) no se pudo quitar de la imagen de Windows (no afecta): $($_.Exception.Message)" -ForegroundColor Yellow }
                }
                break
            }
        }
    }
    if (-not $Simular -and $objetivos.Count -gt 0) {
        $restantes = @(Get-AppxPackage -AllUsers | ForEach-Object { $_.PackageFullName })
        $sinQuitar = 0
        foreach ($pkg in $objetivos) {
            if ($restantes -contains $pkg.PackageFullName) { $sinQuitar++; $Cuenta.aviso++ }
            else { $Cuenta.ok++; Write-Host "  [ok] App: $($pkg.Name)" -ForegroundColor Green }
        }
        if ($sinQuitar -gt 0) {
            Write-Host "  [aviso] $sinQuitar app(s) no se pudieron quitar (registro danado de Windows). No afecta al sistema;" -ForegroundColor Yellow
            Write-Host "          si aparecen en el menu Inicio, desinstalalas con click derecho > Desinstalar." -ForegroundColor Yellow
        }
    }
    if ($objetivos.Count -eq 0) { Write-Host "  No hay apps de la lista instaladas." }
}

# ---------- Servicios ----------
if ($hacerServicios) {
    Titulo "Servicios innecesarios"
    # Disabled = desactivado | Manual = solo arranca si algo lo necesita
    $servicios = [ordered]@{
        'DiagTrack'                                 = 'Disabled'  # Telemetria
        'dmwappushservice'                          = 'Disabled'  # Telemetria (WAP push)
        'RemoteRegistry'                            = 'Disabled'  # Registro remoto (riesgo de seguridad)
        'MapsBroker'                                = 'Manual'    # Mapas descargados
        'lfsvc'                                     = 'Manual'    # Geolocalizacion
        'RetailDemo'                                = 'Manual'    # Modo demo de tienda
        'WMPNetworkSvc'                             = 'Manual'    # Uso compartido de Windows Media Player
        'WerSvc'                                    = 'Manual'    # Informe de errores
        'PhoneSvc'                                  = 'Manual'
        'wisvc'                                     = 'Manual'    # Windows Insider
        'diagnosticshub.standardcollector.service'  = 'Manual'
        'XblAuthManager'                            = 'Manual'    # Xbox Live
        'XblGameSave'                               = 'Manual'
        'XboxNetApiSvc'                             = 'Manual'
        'XboxGipSvc'                                = 'Manual'
        'WalletService'                             = 'Manual'    # Cartera
        'SEMgrSvc'                                  = 'Manual'    # Pagos y NFC
    }
    # SysMain (Superfetch): solo se desactiva si el disco del sistema es SSD
    Write-Host "  Tipo de disco del sistema: $tipoDisco"
    if ($tipoDisco -eq 'SSD') { $servicios['SysMain'] = 'Disabled' }

    foreach ($s in $servicios.GetEnumerator()) {
        $svc = Get-Service -Name $s.Key -ErrorAction SilentlyContinue
        if (-not $svc) { continue }
        $tipo = $s.Value; $nom = $s.Key
        Hacer "Servicio $nom -> $tipo" { Cambiar-Servicio $nom $tipo }
    }
}

# ---------- Tareas programadas de telemetria ----------
if ($recomendado) {
    Titulo "Tareas programadas de telemetria"
    $tareas = @(
        @('\Microsoft\Windows\Application Experience\', 'Microsoft Compatibility Appraiser'),
        @('\Microsoft\Windows\Application Experience\', 'ProgramDataUpdater'),
        @('\Microsoft\Windows\Application Experience\', 'StartupAppTask'),
        @('\Microsoft\Windows\Customer Experience Improvement Program\', 'Consolidator'),
        @('\Microsoft\Windows\Customer Experience Improvement Program\', 'UsbCeip'),
        @('\Microsoft\Windows\Customer Experience Improvement Program\', 'KernelCeipTask'),
        @('\Microsoft\Windows\Autochk\', 'Proxy'),
        @('\Microsoft\Windows\DiskDiagnostic\', 'Microsoft-Windows-DiskDiagnosticDataCollector'),
        @('\Microsoft\Windows\Feedback\Siuf\', 'DmClient'),
        @('\Microsoft\Windows\Feedback\Siuf\', 'DmClientOnScenarioDownload'),
        @('\Microsoft\Windows\Windows Error Reporting\', 'QueueReporting'),
        @('\Microsoft\Windows\Maps\', 'MapsToastTask'),
        @('\Microsoft\Windows\Maps\', 'MapsUpdateTask')
    )
    $encontradas = 0
    foreach ($t in $tareas) {
        $obj = Get-ScheduledTask -TaskPath $t[0] -TaskName $t[1] -ErrorAction SilentlyContinue
        if (-not $obj) { continue }
        $encontradas++
        if ($obj.State -eq 'Disabled') { continue }
        $ruta = $t[0]; $nom = $t[1]
        Hacer "Tarea: $nom" { Guardar-Tarea $ruta $nom $true; Disable-ScheduledTask -TaskPath $ruta -TaskName $nom | Out-Null }
    }
    if ($encontradas -eq 0) { Write-Host "  No se encontraron tareas de telemetria activas." }
}

# ---------- Privacidad, rendimiento y adaptaciones por version ----------
if ($hacerPrivacidad) {
    Titulo "Telemetria, publicidad y efectos visuales ($nombreSO)"
    $CDM = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
    $ajustes = @(
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection', 'AllowTelemetry', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent', 'DisableWindowsConsumerFeatures', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization', 'DODownloadMode', 0),
        @('HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo', 'Enabled', 0),
        @('HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications', 'GlobalUserDisabled', 1),
        @('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize', 'EnableTransparency', 0),
        @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced', 'TaskbarAnimations', 0),
        @('HKCU:\System\GameConfigStore', 'GameDVR_Enabled', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR', 'AllowGameDVR', 0),
        @($CDM, 'SilentInstalledAppsEnabled', 0),
        @($CDM, 'ContentDeliveryAllowed', 0),
        @($CDM, 'OemPreInstalledAppsEnabled', 0),
        @($CDM, 'PreInstalledAppsEnabled', 0),
        @($CDM, 'SoftLandingEnabled', 0),
        @($CDM, 'SystemPaneSuggestionsEnabled', 0),
        @($CDM, 'SubscribedContent-338387Enabled', 0),
        @($CDM, 'SubscribedContent-338388Enabled', 0),
        @($CDM, 'SubscribedContent-338389Enabled', 0),
        @($CDM, 'SubscribedContent-338393Enabled', 0),
        @($CDM, 'SubscribedContent-353694Enabled', 0),
        @($CDM, 'SubscribedContent-353696Enabled', 0)
    )
    if ($esWin11) {
        # Windows 11: Widgets, Chat (Teams) y Copilot
        $ajustes += , @('HKLM:\SOFTWARE\Policies\Microsoft\Dsh', 'AllowNewsAndInterests', 0)
        $ajustes += , @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Chat', 'ChatIcon', 3)
        $ajustes += , @('HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot', 'TurnOffWindowsCopilot', 1)
    } else {
        # Windows 10: Noticias e intereses, Cortana y Personas en la barra de tareas
        $ajustes += , @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds', 'EnableFeeds', 0)
        $ajustes += , @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search', 'AllowCortana', 0)
        $ajustes += , @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\People', 'PeopleBand', 0)
    }
    foreach ($a in $ajustes) {
        $r = $a[0]; $nom = $a[1]; $v = $a[2]
        Hacer "$nom = $v" { Set-Reg $r $nom $v }
    }
    Hacer "Animacion de ventanas desactivada" { Set-Reg 'HKCU:\Control Panel\Desktop\WindowMetrics' 'MinAnimate' '0' 'String' }
}

# ---------- Informe de programas de inicio (solo lectura) ----------
if ($recomendado) {
    Titulo "Programas que arrancan con Windows (usa la opcion 9 para desactivar los que no necesites)"
    $inicioActivos = @(Obtener-Inicio | Where-Object { -not $_.Desactivado })
    if ($inicioActivos.Count -eq 0) { Write-Host "  Ninguno en el registro ni en las carpetas de Inicio." }
    foreach ($i in $inicioActivos) { Write-Host ("  - {0}  ({1})" -f $i.Nombre, $i.Origen) }
}

# ---------- Limpieza ----------
if ($hacerLimpieza) {
    Titulo "Limpieza de archivos"
    Vaciar $env:TEMP
    Vaciar "$env:windir\Temp"
    Vaciar "$env:ProgramData\Microsoft\Windows\WER\ReportQueue"

    Hacer "Cache de Windows Update" {
        Stop-Service wuauserv, bits -Force -ErrorAction SilentlyContinue
        $ErrorActionPreference = 'SilentlyContinue'
        Get-ChildItem "$env:windir\SoftwareDistribution\Download" -Force | Remove-Item -Recurse -Force
        Start-Service bits, wuauserv
    }
    Hacer "Cache de Optimizacion de distribucion" { Delete-DeliveryOptimizationCache -Force }
    Hacer "Papelera de reciclaje"                  { Clear-RecycleBin -Force }
    Hacer "Cache DNS"                              { Clear-DnsClientCache }
    if (-not $Simular) { Write-Host "  Limpieza de componentes de Windows: puede tardar de 5 a 30 minutos y no muestra avance. No cierres la ventana ni apagues la PC." -ForegroundColor Yellow }
    Hacer "Limpieza de componentes de Windows (DISM)" {
        & Dism.exe /Online /Cleanup-Image /StartComponentCleanup | Out-Null
    }
}

# ---------- Extras ----------
if ($DesactivarHibernacion) {
    Titulo "Hibernacion"
    Hacer "Hibernacion desactivada" { Guardar-Hibernacion; & powercfg.exe /hibernate off }
}

if ($DesactivarIndexacion) {
    Titulo "Indexacion de busqueda"
    Hacer "Servicio WSearch -> Disabled" { Cambiar-Servicio 'WSearch' 'Disabled' }
}

if ($MaxRendimiento) {
    Titulo "Plan de energia: Maximo rendimiento"
    if ($equipo.Portatil) { Write-Host "  Aviso: es un portatil; con bateria se va a gastar mas rapido y calentar mas." -ForegroundColor Yellow }
    Hacer "Activar plan Maximo rendimiento (si no existe, Alto rendimiento)" {
        Guardar-Energia
        $patronGuid = '([0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})'
        $guid = $null
        # Si el plan ya existe (de una corrida anterior) se reutiliza, para no duplicarlo
        $linea = (& powercfg.exe /list) | Where-Object { $_ -match 'Ultimate|ximo rendimiento' } | Select-Object -First 1
        if ($linea -and ($linea -match $patronGuid)) { $guid = $Matches[1] }
        if (-not $guid) {
            $salida = (& powercfg.exe -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61) -join ' '
            if ($salida -match $patronGuid) { $guid = $Matches[1] }
        }
        if (-not $guid) { $guid = 'SCHEME_MIN' }   # Alto rendimiento
        & powercfg.exe /setactive $guid
        if ($LASTEXITCODE -ne 0) { throw "powercfg no pudo activar el plan (codigo $LASTEXITCODE)" }
    }
}

if ($ReducirDefender) {
    Titulo "Windows Defender: menos CPU (la proteccion en tiempo real sigue activa)"
    Hacer "Analisis limitados al 20% de CPU (valor por defecto: 50%)" { Guardar-Defender; Set-MpPreference -ScanAvgCPULoadFactor 20 }
    Hacer "Analisis con prioridad baja de CPU"                       { Guardar-Defender; Set-MpPreference -EnableLowCpuPriority $true }
    Hacer "Analisis programados solo cuando la PC esta inactiva"     { Guardar-Defender; Set-MpPreference -ScanOnlyIfIdleEnabled $true }
}

if ($PoliticaActualizaciones) {
    Titulo "Politica de actualizaciones (Security Recommended): las actualizaciones SIGUEN activas"
    $ajustesWU = @(
        # Sin drivers ofrecidos por Windows Update
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Device Metadata', 'PreventDeviceMetadataFromNetwork', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching', 'DontPromptForWindowsUpdate', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching', 'DontSearchWindowsUpdate', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\DriverSearching', 'DriverUpdateWizardWuSearchEnabled', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate', 'ExcludeWUDriversInQualityUpdate', 1),
        # Sin reinicio automatico con la sesion abierta
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'NoAutoRebootWithLoggedOnUsers', 1),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU', 'AUPowerManagement', 0),
        # Canal semestral (dirigido), funciones diferidas 365 dias, calidad (seguridad) 4 dias
        @('HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings', 'BranchReadinessLevel', 20),
        @('HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings', 'DeferFeatureUpdatesPeriodInDays', 365),
        @('HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings', 'DeferQualityUpdatesPeriodInDays', 4)
    )
    foreach ($a in $ajustesWU) {
        $r = $a[0]; $nom = $a[1]; $v = $a[2]
        Hacer "$nom = $v" { Set-Reg $r $nom $v }
    }
}

if ($GestorInicio) { Gestor-Inicio }

if ($OptimizarDisco) {
    Titulo "Disco: salud y optimizacion"
    try {
        foreach ($d in @(Get-PhysicalDisk)) {
            if ($d.HealthStatus -eq 'Healthy') { $col = 'Gray' } else { $col = 'Red' }
            Write-Host ("  {0} | {1} | salud: {2}" -f $d.FriendlyName, $d.MediaType, $d.HealthStatus) -ForegroundColor $col
            try {
                $c = Get-StorageReliabilityCounter -PhysicalDisk $d -ErrorAction Stop
                if ($null -ne $c.Wear) { Write-Host ("     Desgaste: {0}%" -f $c.Wear) }
                if ($null -ne $c.Temperature) { Write-Host ("     Temperatura: {0} C" -f $c.Temperature) }
            } catch {}
            if ($d.HealthStatus -ne 'Healthy') { Write-Host "     ATENCION: el disco reporta problemas. Hace una copia de seguridad ya." -ForegroundColor Red }
        }
    } catch { Write-Host "  No se pudo leer la salud del disco: $($_.Exception.Message)" -ForegroundColor Yellow }

    $vol = Get-PSDrive -Name $unidad
    $pctLibre = [math]::Round(100 * $vol.Free / ($vol.Used + $vol.Free), 0)
    Write-Host ("  Espacio libre en {0}: {1}% ({2:N1} GB)" -f $unidad, $pctLibre, ($vol.Free / 1GB))
    if ($pctLibre -lt 15) { Write-Host "  Aviso: con menos del 15% libre Windows se vuelve lento. Libera espacio (opcion 2 u 11)." -ForegroundColor Yellow }

    if ($tipoDisco -eq 'SSD')     { Hacer "TRIM del SSD" { Optimize-Volume -DriveLetter $unidad -ReTrim } }
    elseif ($tipoDisco -eq 'HDD') { Hacer "Desfragmentar el disco (puede tardar bastante)" { Optimize-Volume -DriveLetter $unidad -Defrag } }
    else { Write-Host "  No se pudo detectar el tipo de disco: no se optimiza para evitar danos." -ForegroundColor Yellow }
}

if ($LimpiezaProfunda) {
    Titulo "Limpieza profunda"
    $navegadores = @(
        @{ Nombre = 'Chrome';  Proc = 'chrome';  Base = "$env:LOCALAPPDATA\Google\Chrome\User Data";             Sub = @('Cache', 'Code Cache', 'GPUCache') },
        @{ Nombre = 'Edge';    Proc = 'msedge';  Base = "$env:LOCALAPPDATA\Microsoft\Edge\User Data";            Sub = @('Cache', 'Code Cache', 'GPUCache') },
        @{ Nombre = 'Brave';   Proc = 'brave';   Base = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"; Sub = @('Cache', 'Code Cache', 'GPUCache') },
        @{ Nombre = 'Firefox'; Proc = 'firefox'; Base = "$env:LOCALAPPDATA\Mozilla\Firefox\Profiles";            Sub = @('cache2') }
    )
    foreach ($nv in $navegadores) {
        if (-not (Test-Path $nv.Base)) { continue }
        if (Get-Process -Name $nv.Proc -ErrorAction SilentlyContinue) {
            Write-Host "  $($nv.Nombre) esta abierto: cerralo y repeti esta opcion para limpiar su cache." -ForegroundColor Yellow
            continue
        }
        $carpetasCache = New-Object System.Collections.ArrayList
        foreach ($perfil in @(Get-ChildItem -Path $nv.Base -Directory -ErrorAction SilentlyContinue)) {
            foreach ($sub in $nv.Sub) {
                $p = Join-Path $perfil.FullName $sub
                if (Test-Path $p) { [void]$carpetasCache.Add($p) }
            }
        }
        if ($carpetasCache.Count -eq 0) { continue }
        Hacer "Cache de $($nv.Nombre) (no se tocan contrasenas ni sesiones)" {
            $ErrorActionPreference = 'SilentlyContinue'
            foreach ($p in $carpetasCache) { Get-ChildItem -Path $p -Force | Remove-Item -Recurse -Force }
        }
    }
    Hacer "Cache de miniaturas" {
        $ErrorActionPreference = 'SilentlyContinue'
        Get-ChildItem "$env:LOCALAPPDATA\Microsoft\Windows\Explorer" -Filter 'thumbcache_*.db' -Force | Remove-Item -Force
    }
    Vaciar "$env:LOCALAPPDATA\CrashDumps"
    Vaciar "$env:windir\Minidump"
    Vaciar "$env:ProgramData\Microsoft\Windows\WER\ReportArchive"
    if (Test-Path "$env:windir\MEMORY.DMP") { Hacer "Volcado de memoria (MEMORY.DMP)" { Remove-Item "$env:windir\MEMORY.DMP" -Force } }
    if (Test-Path "$env:SystemDrive\Windows.old") {
        Write-Host "  Existe Windows.old (version anterior de Windows). Ocupa varios GB: se borra desde" -ForegroundColor Yellow
        Write-Host "  Configuracion > Sistema > Almacenamiento > Archivos temporales (no se borra desde aca)." -ForegroundColor Yellow
    }
}

if ($Mantenimiento) {
    Titulo "Mantenimiento del sistema (puede tardar bastante)"
    Hacer "Reparar la imagen de Windows (DISM /RestoreHealth)" {
        & Dism.exe /Online /Cleanup-Image /RestoreHealth | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "DISM devolvio el codigo $LASTEXITCODE" }
    }
    Hacer "Verificar archivos del sistema (SFC /scannow)" {
        & sfc.exe /scannow | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "SFC devolvio el codigo $LASTEXITCODE (detalles en C:\Windows\Logs\CBS\CBS.log)" }
    }
}

if ($SeguridadExtra) {
    Titulo "Seguridad extra (sin costo de rendimiento)"
    Hacer "Defender: bloquear aplicaciones potencialmente no deseadas" { Guardar-Defender; Set-MpPreference -PUAProtection Enabled }
    Hacer "SMBv1 desactivado (puede afectar a equipos/NAS muy viejos)" { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' 0 }
    Hacer "Autorun/Autoplay desactivado en todas las unidades" { Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 }
    Hacer "Asistencia remota desactivada" { Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0 }
}

if ($AhorroRam) {
    Titulo "Ahorro extra de RAM (seguro y reversible con la opcion R)"
    $ajustesRam = @(
        # Edge: no precargarse al iniciar ni seguir en segundo plano al cerrarlo
        @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'StartupBoostEnabled', 0),
        @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'BackgroundModeEnabled', 0),
        # Busqueda del menu Inicio sin sugerencias web de Bing
        @('HKCU:\Software\Policies\Microsoft\Windows\Explorer', 'DisableSearchBoxSuggestions', 1),
        @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Search', 'BingSearchEnabled', 0)
    )
    if (-not $esWin11) { $ajustesRam += , @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Search', 'CortanaConsent', 0) }
    # Chrome: solo si esta instalado
    if ((Test-Path "$env:ProgramFiles\Google\Chrome") -or (Test-Path "${env:ProgramFiles(x86)}\Google\Chrome") -or (Test-Path "$env:LOCALAPPDATA\Google\Chrome")) {
        $ajustesRam += , @('HKLM:\SOFTWARE\Policies\Google\Chrome', 'BackgroundModeEnabled', 0)
    }
    foreach ($a in $ajustesRam) {
        $r = $a[0]; $nom = $a[1]; $v = $a[2]
        Hacer "$nom = $v" { Set-Reg $r $nom $v }
    }
    Write-Host "  Nota: Edge/Chrome pueden mostrar 'administrado por tu organizacion'; es normal con estas politicas." -ForegroundColor DarkGray
    Write-Host "  Para ver donde se va tu RAM: opcion I (informe) y opcion 9 (programas de inicio)." -ForegroundColor DarkGray
}

if ($DesactivarOneDrive) {
    Titulo "OneDrive"
    $seguirOD = $true
    $cuentasOD = @(Get-ChildItem -Path 'HKCU:\Software\Microsoft\OneDrive\Accounts' -ErrorAction SilentlyContinue)
    if ($cuentasOD.Count -gt 0 -and -not $Simular) {
        Write-Host "  OneDrive tiene una cuenta iniciada en esta PC. Si tenes archivos 'solo en la nube'," -ForegroundColor Yellow
        Write-Host "  dejarian de estar disponibles. Si usas OneDrive, no sigas." -ForegroundColor Yellow
        if (-not (Preguntar-SN "Desactivar OneDrive igual?" ([bool]$ConfirmarOneDrive))) { $seguirOD = $false; Write-Host "  OneDrive no se modifico." }
    }
    if ($seguirOD) {
        Hacer "OneDrive: desactivar la sincronizacion (politica)" { Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive' 'DisableFileSyncNGSC' 1 }
        Hacer "OneDrive: cerrar el proceso" { Stop-Process -Name OneDrive -Force -ErrorAction SilentlyContinue }
    }
}

# ---------- winget y aplicaciones ----------
if ($InstalarWinget) { Instalar-Winget }
if ($InstalarApps) { Instalar-Apps @($InstalarApps -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
if ($ActualizarApps) { Actualizar-Apps }
if ($ExportarApps) { Exportar-Apps $ExportarApps }
if ($ImportarApps) { Importar-Apps $ImportarApps }

# ---------- DNS privado ----------
if ($ProbarDns) {
    $pvp = @($ProveedoresDns | Where-Object { $_.Id -eq $ProbarDns }) | Select-Object -First 1
    if ($pvp) { Probar-Dns $pvp } else { Write-Host "  [aviso] Proveedor de DNS desconocido: $ProbarDns" -ForegroundColor Yellow }
}
if ($DnsAutomatico) { Dns-Automatico; Guardar-Estado }
if ($DnsProveedor) {
    $pvd = @($ProveedoresDns | Where-Object { $_.Id -eq $DnsProveedor }) | Select-Object -First 1
    if ($pvd) { Aplicar-Dns $pvd $DnsCifrado; Guardar-Estado } else { Write-Host "  [aviso] Proveedor de DNS desconocido: $DnsProveedor" -ForegroundColor Yellow }
}

# ---------- Reparaciones y respaldo ----------
if ($Reparar) { Ejecutar-Reparacion $Reparar }
if ($RespaldoTamanos) { Respaldo-Tamanos @($RespaldoItems -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) $RespaldoDestino }
elseif ($RespaldoDestino) { Respaldo-Copiar $RespaldoDestino @($RespaldoItems -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

# ---------- Auditoria de seguridad ----------
if ($haceAuditoria) {
    Ejecutar-Auditoria
    $corregibles = @($Hallazgos | Where-Object { $_.Num -gt 0 })
    $aplicar = @()
    if ($corregibles.Count -gt 0) {
        if ($CorregirSeguridad) {
            $aplicar = @($corregibles | Where-Object { $_.Seguro })
        } elseif ($usarMenu) {
            Write-Host ""
            Write-Host "  Correcciones disponibles: C1 a C$($corregibles.Count). Escribi los numeros (ej: 1 3), T = todas las seguras, Enter = ninguna." -ForegroundColor Cyan
            $resp = ([string](Read-Host "Corregir")).Trim().ToUpper()
            if ($resp -eq 'T') { $aplicar = @($corregibles | Where-Object { $_.Seguro }) }
            elseif ($resp) {
                foreach ($tk in ($resp -split '[\s,]+')) {
                    $num = 0
                    if ([int]::TryParse($tk.TrimStart('C'), [ref]$num)) {
                        $elegido = $corregibles | Where-Object { $_.Num -eq $num } | Select-Object -First 1
                        if ($elegido) { $aplicar += $elegido }
                    }
                }
                $aplicar = @($aplicar | Select-Object -Unique)
            }
        } elseif (-not $AuditarJson) {
            Write-Host "  Hay correcciones disponibles: ejecuta con -CorregirSeguridad para aplicar las seguras." -ForegroundColor Yellow
        }
    }
    if ($aplicar.Count -gt 0) {
        if (-not (Aplicar-Correcciones $aplicar)) {
            try { Stop-Transcript | Out-Null } catch {}
            return
        }
    }
}

# ---------- Correcciones elegidas desde la ventana ----------
if ($CorregirIds) {
    $ids = @($CorregirIds -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $listaFix = @(Cargar-Hallazgos-Json $HallazgosJson)
    $aplicar = @($listaFix | Where-Object { $_.FixId -and ($ids -contains [string]$_.FixId) -and $_.Nivel -ne 'ok' })
    if ($aplicar.Count -eq 0) { Write-Host "  No se encontraron esas correcciones en el resultado de la auditoria. Audita de nuevo." -ForegroundColor Yellow }
    elseif (-not (Aplicar-Correcciones $aplicar)) {
        try { Stop-Transcript | Out-Null } catch {}
        return
    }
}

# Lo que se cambio queda guardado para poder deshacerlo (opcion R)
if ($haceCambios) { Guardar-Estado }

# ---------- Verificacion de seguridad ----------
if ($recomendado -or $ReducirDefender -or $PoliticaActualizaciones -or $SeguridadExtra) {
    Titulo "Verificacion de seguridad (todo debe seguir activo)"
    try {
        $mp = Get-MpComputerStatus
        Write-Host ("  Defender: antivirus={0}  tiempo real={1}" -f $mp.AntivirusEnabled, $mp.RealTimeProtectionEnabled)
    } catch { Write-Host "  Defender: no se pudo consultar (puede haber otro antivirus activo)" }
    Get-NetFirewallProfile | ForEach-Object { Write-Host ("  Firewall {0}: {1}" -f $_.Name, $_.Enabled) }
    Write-Host ("  Windows Update: {0}" -f (Get-Service wuauserv).StartType)
}

# ---------- Resumen ----------
Titulo "Resumen"
if ($haceCambios) {
    $libreDespues = (Get-PSDrive -Name $unidad).Free
    Write-Host ("  Cambios aplicados: {0}   Errores: {1}   Avisos: {2}" -f $Cuenta.ok, $Cuenta.error, $Cuenta.aviso)
    Write-Host ("  Espacio liberado: {0:N2} GB" -f (($libreDespues - $libreAntes) / 1GB))
    if ($Simular) {
        Write-Host "  (Modo simulacion: no se cambio nada)" -ForegroundColor Yellow
    } else {
        Write-Host "  Para comparar RAM y arranque, reinicia y usa la opcion I (antes de reiniciar los numeros no sirven)." -ForegroundColor DarkGray
        Write-Host "  Reinicia la PC para aplicar todos los cambios. Para deshacerlos: opcion R del menu." -ForegroundColor Yellow
    }
} else {
    Write-Host "  Listo."
}
try { Stop-Transcript | Out-Null } catch {}
}

function Opciones-Actuales {
    $rec = $null
    if ($usarMenu) { $rec = [bool]$recomendado }
    return @{ Simular = [bool]$Simular; Optimizar = [bool]$Optimizar; QuitarXbox = [bool]$QuitarXbox; DesactivarHibernacion = [bool]$DesactivarHibernacion; DesactivarIndexacion = [bool]$DesactivarIndexacion; MaxRendimiento = [bool]$MaxRendimiento; ReducirDefender = [bool]$ReducirDefender; PoliticaActualizaciones = [bool]$PoliticaActualizaciones; GestorInicio = [bool]$GestorInicio; OptimizarDisco = [bool]$OptimizarDisco; LimpiezaProfunda = [bool]$LimpiezaProfunda; Mantenimiento = [bool]$Mantenimiento; SeguridadExtra = [bool]$SeguridadExtra; AhorroRam = [bool]$AhorroRam; DesactivarOneDrive = [bool]$DesactivarOneDrive; Informe = [bool]$Informe; Restaurar = [bool]$Restaurar; Auditar = [bool]$Auditar; CorregirSeguridad = [bool]$CorregirSeguridad; InstalarWinget = [bool]$InstalarWinget; ActualizarApps = [bool]$ActualizarApps; SinPreguntas = [bool]$SinPreguntas; ConfirmarOneDrive = [bool]$ConfirmarOneDrive; InstalarApps = [string]$InstalarApps; CorregirIds = [string]$CorregirIds; AuditarJson = [string]$AuditarJson; HallazgosJson = [string]$HallazgosJson; ExportarApps = [string]$ExportarApps; ImportarApps = [string]$ImportarApps; DnsProveedor = [string]$DnsProveedor; ProbarDns = [string]$ProbarDns; Reparar = [string]$Reparar; RestaurarIds = [string]$RestaurarIds; RespaldoDestino = [string]$RespaldoDestino; RespaldoItems = [string]$RespaldoItems; RespaldoTamanos = [bool]$RespaldoTamanos; DnsCifrado = [bool]$DnsCifrado; DnsAutomatico = [bool]$DnsAutomatico; UsarMenu = [bool]$usarMenu; Recomendado = $rec }
}

# ---------- Ventana grafica (por defecto) o menu de texto ----------
$ligados = @($PSBoundParameters.Keys | Where-Object { $_ -ne 'Texto' -and $_ -ne 'CapturarPantallas' -and $_ -ne 'CapturarJson' }).Count
if ((-not $SinMenu) -and ($ligados -eq 0) -and (-not $Texto)) {
    $guiMostrada = $false
    try { $guiMostrada = [bool](Mostrar-Gui) }
    catch { Write-Host "  No se pudo abrir la ventana grafica ($($_.Exception.Message)). Se usa el menu de texto." -ForegroundColor Yellow }
    if ($guiMostrada) { return }
}

# Todo lo que sigue se repite hasta que elijas salir (solo en modo menu de texto)
$repetir = $false
do {
$usarMenu = (-not $SinMenu) -and ($ligados -eq 0)

# ---------- Menu ----------
if ($usarMenu) {
    $n = @()
    while ($n.Count -eq 0) {
        Clear-Host
        Write-Host "===== OPTIMIZADOR DE WINDOWS =====" -ForegroundColor Cyan
        Write-Host ("  {0} {1} | {2} | {3} GB RAM | Disco {4} | {5}" -f $nombreSO, $equipo.Version, $equipo.CPU, $equipo.RamGB, $tipoDisco, $tipoEquipo) -ForegroundColor DarkGray
        foreach ($sug in $sugerencias) { Write-Host "  > $sug" -ForegroundColor Yellow }
        Write-Host ""
        Write-Host "  1. SIMULAR    - muestra lo que haria, sin cambiar nada"
        Write-Host "  2. OPTIMIZAR  - aplica todos los cambios recomendados"
        Write-Host ""
        Write-Host "  Extras (opcionales, se ejecutan por separado):"
        Write-Host "   3. Quitar las apps de Xbox"
        Write-Host "   4. Desactivar hibernacion (anula el inicio rapido)"
        Write-Host "   5. Desactivar indexacion de busqueda (util en discos mecanicos)"
        Write-Host "   6. Plan de energia MAXIMO RENDIMIENTO (mas consumo y calor)"
        Write-Host "   7. Reducir el uso de CPU de Windows Defender (la proteccion sigue activa)"
        Write-Host "   8. Politica de actualizaciones (estilo Chris Titus: Security Recommended)"
        Write-Host "   9. Programas de inicio: elegir cuales desactivar"
        Write-Host "  10. Disco: salud + TRIM (SSD) o desfragmentar (HDD)"
        Write-Host "  11. Limpieza profunda (cache de navegadores, miniaturas, volcados)"
        Write-Host "  12. Mantenimiento del sistema (DISM + SFC, tarda bastante)"
        Write-Host "  13. Seguridad extra (apps no deseadas, SMBv1, Autorun, asistencia remota)"
        Write-Host "  14. Ahorro extra de RAM (navegadores en segundo plano, busqueda web del Inicio)"
        Write-Host "  15. Desactivar OneDrive (solo si NO lo usas)"
        Write-Host "  16. DNS privado AdGuard (bloquea anuncios y rastreadores; se deshace con R)"
        Write-Host ""
        Write-Host "  A. Auditoria de seguridad (solo lee; despues te ofrece corregir)"
        Write-Host "  I. Informe (RAM, procesos, arranque) comparado con antes"
        Write-Host "  R. Restaurar: deshacer los cambios hechos por este script"
        Write-Host "  S. Salir"
        Write-Host ""
        Write-Host "  Tip: se pueden combinar, por ejemplo '2 3 6' = optimizar + Xbox + max. rendimiento." -ForegroundColor DarkGray
        $r = ([string](Read-Host "Opcion")).Trim().ToUpper()
        if ($r -eq 'S') { Finalizar-Sesion; return }
        $n = @($r -split '[\s,]+' | Where-Object { $_ -match '^([1-9]|1[0-6]|A|I|R)$' })
    }
    $QuitarXbox              = [switch]($n -contains '3')
    $DesactivarHibernacion   = [switch]($n -contains '4')
    $DesactivarIndexacion    = [switch]($n -contains '5')
    $MaxRendimiento          = [switch]($n -contains '6')
    $ReducirDefender         = [switch]($n -contains '7')
    $PoliticaActualizaciones = [switch]($n -contains '8')
    $GestorInicio            = [switch]($n -contains '9')
    $OptimizarDisco          = [switch]($n -contains '10')
    $LimpiezaProfunda        = [switch]($n -contains '11')
    $Mantenimiento           = [switch]($n -contains '12')
    $SeguridadExtra          = [switch]($n -contains '13')
    $AhorroRam               = [switch]($n -contains '14')
    $DesactivarOneDrive      = [switch]($n -contains '15')
    $DnsAutomatico           = [switch]$false
    $ProbarDns               = ''
    if ($n -contains '16') { $DnsProveedor = 'adguard'; $DnsCifrado = [switch]$true } else { $DnsProveedor = ''; $DnsCifrado = [switch]$false }
    $Auditar                 = [switch]($n -contains 'A')
    $CorregirSeguridad       = [switch]$false
    $Informe                 = [switch]($n -contains 'I')
    $Restaurar               = [switch]($n -contains 'R')
    $Simular                 = [switch]($n -contains '1')
    $recomendado = ($n -contains '1') -or ($n -contains '2')
    Clear-Host
}

Ejecutar-Seleccion (Opciones-Actuales)

if ($usarMenu) {
    Write-Host ""
    $resp = ([string](Read-Host "Presiona Enter para volver al menu (o S para salir)")).Trim().ToUpper()
    $repetir = ($resp -ne 'S')
} else {
    $repetir = $false
}
} while ($repetir)

Finalizar-Sesion
