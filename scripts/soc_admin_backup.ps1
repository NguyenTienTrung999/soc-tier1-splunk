# Benign admin maintenance script used as a controlled False Positive in SOC Lab 2
$freeGB = [math]::Round((Get-PSDrive G).Free / 1GB, 1)
$stamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Write-Output "[$stamp] [SOC-ADMIN-BACKUP] Disk G: free=${freeGB}GB - status OK"
