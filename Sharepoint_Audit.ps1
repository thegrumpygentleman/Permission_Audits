#Requires -Modules PnP.PowerShell

<#
.SYNOPSIS
    SharePoint Online Permissions and External Links Audit Script
.DESCRIPTION
    This script audits all SharePoint sites in your tenant for:
    - File and folder permissions
    - External sharing links
    - Site collection permissions
.NOTES
    Prerequisites:
    - Install PnP PowerShell: Install-Module -Name PnP.PowerShell -Force
    - Azure App Registration with appropriate permissions
    - Global Admin or SharePoint Admin permissions
    
    Required App Registration Permissions:
    - Sites.FullControl.All (Application)
    - User.Read.All (Application)
    - Directory.Read.All (Application)
    
    Authentication Methods:
    1. Client Secret: -ClientId "xxx" -ClientSecret "xxx"
    2. Certificate Thumbprint: -ClientId "xxx" -CertificateThumbprint "xxx" -TenantId "xxx"
    3. Certificate File: -ClientId "xxx" -CertificatePath "cert.pfx" -CertificatePassword "xxx"
    
.EXAMPLE
    # Using Client Secret
    .\SharePointAudit.ps1 -TenantUrl "https://contoso-admin.sharepoint.com" -ClientId "12345678-1234-1234-1234-123456789012" -ClientSecret "your-secret-here"
    
.EXAMPLE
    # Using Certificate Thumbprint
    .\SharePointAudit.ps1 -TenantUrl "https://contoso-admin.sharepoint.com" -ClientId "12345678-1234-1234-1234-123456789012" -CertificateThumbprint "ABCDEF1234567890" -TenantId "87654321-4321-4321-4321-210987654321"
    
.EXAMPLE
    # External links only
    .\SharePointAudit.ps1 -TenantUrl "https://contoso-admin.sharepoint.com" -ClientId "12345678-1234-1234-1234-123456789012" -ClientSecret "your-secret-here" -ExternalLinksOnly
#>

param(
    [Parameter(Mandatory=$true)]
    [string]$TenantUrl,  # e.g., "https://contoso-admin.sharepoint.com"
    
    [Parameter(Mandatory=$true)]
    [string]$ClientId,   # Azure App Registration Client ID
    
    [Parameter(Mandatory=$false)]
    [string]$ClientSecret,  # Client Secret (for app-only auth)
    
    [Parameter(Mandatory=$false)]
    [string]$CertificateThumbprint,  # Certificate thumbprint (alternative to client secret)
    
    [Parameter(Mandatory=$false)]
    [string]$CertificatePath,  # Path to certificate file (.pfx)
    
    [Parameter(Mandatory=$false)]
    [string]$CertificatePassword,  # Certificate password if using .pfx file
    
    [Parameter(Mandatory=$false)]
    [string]$TenantId,   # Tenant ID (required for some auth methods)
    
    [Parameter(Mandatory=$false)]
    [string]$OutputPath = ".\SharePointAudit_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv",
    
    [Parameter(Mandatory=$false)]
    [switch]$IncludeInheritedPermissions,
    
    [Parameter(Mandatory=$false)]
    [switch]$ExternalLinksOnly
)

# Initialize results array
$AuditResults = @()

function Connect-SharePointWithClientId {
    param(
        [string]$SiteUrl,
        [string]$ClientId,
        [string]$ClientSecret,
        [string]$CertificateThumbprint,
        [string]$CertificatePath,
        [string]$CertificatePassword,
        [string]$TenantId
    )
    
    try {
        # Method 1: Client Secret
        if ($ClientSecret) {
            Write-LogMessage "Connecting with Client ID and Secret..."
            $secureSecret = ConvertTo-SecureString $ClientSecret -AsPlainText -Force
            Connect-PnPOnline -Url $SiteUrl -ClientId $ClientId -ClientSecret $secureSecret
        }
        # Method 2: Certificate Thumbprint (cert must be in cert store)
        elseif ($CertificateThumbprint) {
            Write-LogMessage "Connecting with Client ID and Certificate Thumbprint..."
            if ($TenantId) {
                Connect-PnPOnline -Url $SiteUrl -ClientId $ClientId -Thumbprint $CertificateThumbprint -Tenant $TenantId
            } else {
                Connect-PnPOnline -Url $SiteUrl -ClientId $ClientId -Thumbprint $CertificateThumbprint
            }
        }
        # Method 3: Certificate file (.pfx)
        elseif ($CertificatePath) {
            Write-LogMessage "Connecting with Client ID and Certificate File..."
            if ($CertificatePassword) {
                $secureCertPassword = ConvertTo-SecureString $CertificatePassword -AsPlainText -Force
                Connect-PnPOnline -Url $SiteUrl -ClientId $ClientId -CertificatePath $CertificatePath -CertificatePassword $secureCertPassword
            } else {
                Connect-PnPOnline -Url $SiteUrl -ClientId $ClientId -CertificatePath $CertificatePath
            }
        }
        # Method 4: Interactive with Client ID (fallback)
        else {
            Write-LogMessage "No authentication method specified. Using interactive auth with Client ID..."
            Connect-PnPOnline -Url $SiteUrl -ClientId $ClientId -Interactive
        }
        
        Write-LogMessage "Successfully connected to: $SiteUrl" -Level "SUCCESS"
        return $true
    }
    catch {
        Write-LogMessage "Failed to connect to $SiteUrl : $($_.Exception.Message)" -Level "ERROR"
        return $false
    }
}

function Write-LogMessage {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Host "[$timestamp] [$Level] $Message" -ForegroundColor $(
        switch($Level) {
            "ERROR" { "Red" }
            "WARNING" { "Yellow" }
            "SUCCESS" { "Green" }
            default { "White" }
        }
    )
}

function Get-SharePointSites {
    try {
        Write-LogMessage "Retrieving all SharePoint sites..."
        $sites = Get-PnPTenantSite -Detailed | Where-Object { $_.Template -notlike "*REDIRECTSITE*" }
        Write-LogMessage "Found $($sites.Count) SharePoint sites" -Level "SUCCESS"
        return $sites
    }
    catch {
        Write-LogMessage "Error retrieving sites: $($_.Exception.Message)" -Level "ERROR"
        return @()
    }
}

function Get-SitePermissions {
    param([string]$SiteUrl)
    
    try {
        $connected = Connect-SharePointWithClientId -SiteUrl $SiteUrl -ClientId $ClientId -ClientSecret $ClientSecret -CertificateThumbprint $CertificateThumbprint -CertificatePath $CertificatePath -CertificatePassword $CertificatePassword -TenantId $TenantId
        
        if (-not $connected) {
            Write-LogMessage "Skipping site permissions for $SiteUrl due to connection failure" -Level "WARNING"
            return
        }
        
        # Get site collection permissions
        $siteGroups = Get-PnPGroup
        $siteUsers = Get-PnPUser
        
        foreach ($group in $siteGroups) {
            $groupUsers = Get-PnPGroupMember -Identity $group.Id -ErrorAction SilentlyContinue
            
            foreach ($user in $groupUsers) {
                $AuditResults += [PSCustomObject]@{
                    SiteUrl = $SiteUrl
                    ItemType = "Site"
                    ItemPath = "/"
                    PrincipalType = "Group"
                    PrincipalName = $group.Title
                    UserName = $user.Title
                    UserEmail = $user.Email
                    Permission = $group.Title
                    IsExternal = $user.Email -like "*#ext#*" -or $user.PrincipalType -eq "SecurityGroup"
                    HasExternalLinks = $false
                    LinkType = ""
                    Inherited = $false
                }
            }
        }
        
        # Get direct site users
        foreach ($user in $siteUsers) {
            if ($user.PrincipalType -eq "User" -and $user.Email) {
                $AuditResults += [PSCustomObject]@{
                    SiteUrl = $SiteUrl
                    ItemType = "Site"
                    ItemPath = "/"
                    PrincipalType = "User"
                    PrincipalName = $user.Title
                    UserName = $user.Title
                    UserEmail = $user.Email
                    Permission = "Direct Access"
                    IsExternal = $user.Email -like "*#ext#*"
                    HasExternalLinks = $false
                    LinkType = ""
                    Inherited = $false
                }
            }
        }
        
        Write-LogMessage "Retrieved site-level permissions for: $SiteUrl" -Level "SUCCESS"
    }
    catch {
        Write-LogMessage "Error getting site permissions for $SiteUrl : $($_.Exception.Message)" -Level "ERROR"
    }
}

function Get-LibraryPermissions {
    param([string]$SiteUrl)
    
    try {
        $connected = Connect-SharePointWithClientId -SiteUrl $SiteUrl -ClientId $ClientId -ClientSecret $ClientSecret -CertificateThumbprint $CertificateThumbprint -CertificatePath $CertificatePath -CertificatePassword $CertificatePassword -TenantId $TenantId
        
        if (-not $connected) {
            Write-LogMessage "Skipping library permissions for $SiteUrl due to connection failure" -Level "WARNING"
            return
        }
        
        # Get all document libraries
        $libraries = Get-PnPList | Where-Object { $_.BaseType -eq "DocumentLibrary" -and $_.Hidden -eq $false }
        
        foreach ($library in $libraries) {
            Write-LogMessage "Scanning library: $($library.Title)"
            
            # Get unique permissions on library level
            $libraryPermissions = Get-PnPListPermissions -Identity $library.Id
            
            foreach ($permission in $libraryPermissions) {
                $AuditResults += [PSCustomObject]@{
                    SiteUrl = $SiteUrl
                    ItemType = "Library"
                    ItemPath = $library.Title
                    PrincipalType = $permission.Member.PrincipalType
                    PrincipalName = $permission.Member.Title
                    UserName = $permission.Member.Title
                    UserEmail = if($permission.Member.Email) { $permission.Member.Email } else { "" }
                    Permission = ($permission.RoleDefinitionBindings | ForEach-Object { $_.Name }) -join ", "
                    IsExternal = if($permission.Member.Email) { $permission.Member.Email -like "*#ext#*" } else { $false }
                    HasExternalLinks = $false
                    LinkType = ""
                    Inherited = $false
                }
            }
            
            # Get all items in library
            try {
                $items = Get-PnPListItem -List $library.Id -PageSize 1000
                
                foreach ($item in $items) {
                    # Check for unique permissions
                    if ($item.HasUniqueRoleAssignments) {
                        $itemPermissions = Get-PnPListItemPermissions -List $library.Id -Identity $item.Id
                        
                        foreach ($permission in $itemPermissions) {
                            $AuditResults += [PSCustomObject]@{
                                SiteUrl = $SiteUrl
                                ItemType = if($item.FileSystemObjectType -eq "File") { "File" } else { "Folder" }
                                ItemPath = "$($library.Title)$($item['FileRef'])"
                                PrincipalType = $permission.Member.PrincipalType
                                PrincipalName = $permission.Member.Title
                                UserName = $permission.Member.Title
                                UserEmail = if($permission.Member.Email) { $permission.Member.Email } else { "" }
                                Permission = ($permission.RoleDefinitionBindings | ForEach-Object { $_.Name }) -join ", "
                                IsExternal = if($permission.Member.Email) { $permission.Member.Email -like "*#ext#*" } else { $false }
                                HasExternalLinks = $false
                                LinkType = ""
                                Inherited = $false
                            }
                        }
                    }
                    
                    # Check for sharing links (external links)
                    try {
                        if ($item.FileSystemObjectType -eq "File") {
                            $sharingInfo = Get-PnPFileSharingInformation -Identity $item['FileRef'] -ErrorAction SilentlyContinue
                            
                            if ($sharingInfo.SharingLinks.Count -gt 0) {
                                foreach ($link in $sharingInfo.SharingLinks) {
                                    $AuditResults += [PSCustomObject]@{
                                        SiteUrl = $SiteUrl
                                        ItemType = "File"
                                        ItemPath = "$($library.Title)$($item['FileRef'])"
                                        PrincipalType = "SharingLink"
                                        PrincipalName = "Anonymous/External Link"
                                        UserName = "External Link"
                                        UserEmail = ""
                                        Permission = $link.LinkKind
                                        IsExternal = $true
                                        HasExternalLinks = $true
                                        LinkType = $link.LinkKind
                                        Inherited = $false
                                    }
                                }
                            }
                        }
                    }
                    catch {
                        # Sharing info might not be available for all files
                    }
                }
            }
            catch {
                Write-LogMessage "Error scanning items in library $($library.Title): $($_.Exception.Message)" -Level "WARNING"
            }
        }
        
        Write-LogMessage "Completed library scan for: $SiteUrl" -Level "SUCCESS"
    }
    catch {
        Write-LogMessage "Error scanning libraries for $SiteUrl : $($_.Exception.Message)" -Level "ERROR"
    }
}

function Export-Results {
    param([array]$Results, [string]$Path)
    
    try {
        if ($Results.Count -gt 0) {
            $Results | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
            Write-LogMessage "Results exported to: $Path" -Level "SUCCESS"
            Write-LogMessage "Total records: $($Results.Count)" -Level "SUCCESS"
        } else {
            Write-LogMessage "No results to export" -Level "WARNING"
        }
    }
    catch {
        Write-LogMessage "Error exporting results: $($_.Exception.Message)" -Level "ERROR"
    }
}

# Main execution
try {
    Write-LogMessage "Starting SharePoint permissions audit..." -Level "SUCCESS"
    Write-LogMessage "Tenant URL: $TenantUrl"
    Write-LogMessage "Output Path: $OutputPath"
    
    # Connect to SharePoint Admin Center
    Write-LogMessage "Connecting to SharePoint Admin Center..."
    $connected = Connect-SharePointWithClientId -SiteUrl $TenantUrl -ClientId $ClientId -ClientSecret $ClientSecret -CertificateThumbprint $CertificateThumbprint -CertificatePath $CertificatePath -CertificatePassword $CertificatePassword -TenantId $TenantId
    
    if (-not $connected) {
        Write-LogMessage "Failed to connect to SharePoint Admin Center. Exiting." -Level "ERROR"
        exit 1
    }
    
    # Get all sites
    $sites = Get-SharePointSites
    
    if ($sites.Count -eq 0) {
        Write-LogMessage "No sites found or unable to retrieve sites" -Level "ERROR"
        exit
    }
    
    # Process each site
    $siteCount = 0
    foreach ($site in $sites) {
        $siteCount++
        Write-LogMessage "Processing site $siteCount of $($sites.Count): $($site.Url)"
        
        try {
            # Get site-level permissions
            if (-not $ExternalLinksOnly) {
                Get-SitePermissions -SiteUrl $site.Url
            }
            
            # Get library and item permissions
            Get-LibraryPermissions -SiteUrl $site.Url
            
            Write-LogMessage "Completed site: $($site.Url)" -Level "SUCCESS"
        }
        catch {
            Write-LogMessage "Error processing site $($site.Url): $($_.Exception.Message)" -Level "ERROR"
        }
        
        # Disconnect to avoid connection limits
        Disconnect-PnPOnline
    }
    
    # Filter results if needed
    if ($ExternalLinksOnly) {
        $AuditResults = $AuditResults | Where-Object { $_.IsExternal -eq $true -or $_.HasExternalLinks -eq $true }
    }
    
    # Export results
    Export-Results -Results $AuditResults -Path $OutputPath
    
    Write-LogMessage "Audit completed successfully!" -Level "SUCCESS"
    Write-LogMessage "Summary:"
    Write-LogMessage "- Sites processed: $($sites.Count)"
    Write-LogMessage "- Total permission records: $($AuditResults.Count)"
    Write-LogMessage "- External users/links: $(($AuditResults | Where-Object { $_.IsExternal -eq $true -or $_.HasExternalLinks -eq $true }).Count)"
    
}
catch {
    Write-LogMessage "Critical error during execution: $($_.Exception.Message)" -Level "ERROR"
}
finally {
    # Ensure we disconnect
    try { Disconnect-PnPOnline } catch { }
}
