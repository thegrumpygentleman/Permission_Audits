#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Active Directory Audit Script
.DESCRIPTION
    Comprehensive audit script that gathers information about AD users, groups, 
    computers, and organizational units. Exports results to CSV files.
.NOTES
    Author: Daniel McInerney
    Date: 2026-01-06
    Requires: Active Directory PowerShell Module and appropriate permissions
#>

# Set error action preference
$ErrorActionPreference = "Continue"

# Create output directory with timestamp
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$outputPath = ".\AD_Audit_$timestamp"
New-Item -ItemType Directory -Path $outputPath -Force | Out-Null

Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "Active Directory Audit Script" -ForegroundColor Cyan
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "Output Directory: $outputPath" -ForegroundColor Green
Write-Host ""

# Function to handle errors gracefully
function Write-AuditLog {
    param($Message, $Type = "Info")
    $color = switch($Type) {
        "Error" { "Red" }
        "Warning" { "Yellow" }
        "Success" { "Green" }
        default { "White" }
    }
    Write-Host "[$Type] $Message" -ForegroundColor $color
}

# ===== 1. DOMAIN INFORMATION =====
Write-AuditLog "Gathering Domain Information..." "Info"
try {
    $domain = Get-ADDomain
    $domainInfo = [PSCustomObject]@{
        DomainName = $domain.DNSRoot
        NetBIOSName = $domain.NetBIOSName
        DomainMode = $domain.DomainMode
        ForestMode = (Get-ADForest).ForestMode
        DomainControllers = ($domain.ReplicaDirectoryServers -join "; ")
        PDCEmulator = $domain.PDCEmulator
    }
    $domainInfo | Export-Csv -Path "$outputPath\Domain_Information.csv" -NoTypeInformation
    Write-AuditLog "Domain information exported successfully" "Success"
} catch {
    Write-AuditLog "Error gathering domain information: $_" "Error"
}

# ===== 2. USER ACCOUNTS =====
Write-AuditLog "Gathering User Account Information..." "Info"
try {
    $users = Get-ADUser -Filter * -Properties * | Select-Object `
        @{Name="UserName";Expression={$_.SamAccountName}},
        @{Name="DisplayName";Expression={$_.DisplayName}},
        @{Name="FirstName";Expression={$_.GivenName}},
        @{Name="LastName";Expression={$_.Surname}},
        @{Name="Email";Expression={$_.EmailAddress}},
        @{Name="Title";Expression={$_.Title}},
        @{Name="Department";Expression={$_.Department}},
        @{Name="Manager";Expression={$_.Manager}},
        @{Name="Enabled";Expression={$_.Enabled}},
        @{Name="LockedOut";Expression={$_.LockedOut}},
        @{Name="PasswordExpired";Expression={$_.PasswordExpired}},
        @{Name="PasswordNeverExpires";Expression={$_.PasswordNeverExpires}},
        @{Name="PasswordLastSet";Expression={$_.PasswordLastSet}},
        @{Name="LastLogonDate";Expression={$_.LastLogonDate}},
        @{Name="WhenCreated";Expression={$_.WhenCreated}},
        @{Name="WhenChanged";Expression={$_.WhenChanged}},
        @{Name="DistinguishedName";Expression={$_.DistinguishedName}},
        @{Name="AccountExpirationDate";Expression={$_.AccountExpirationDate}},
        @{Name="Description";Expression={$_.Description}}
    
    $users | Export-Csv -Path "$outputPath\Users_All.csv" -NoTypeInformation
    Write-AuditLog "Found $($users.Count) user accounts" "Success"
} catch {
    Write-AuditLog "Error gathering user information: $_" "Error"
}

# ===== 3. DISABLED USERS =====
Write-AuditLog "Gathering Disabled User Accounts..." "Info"
try {
    $disabledUsers = $users | Where-Object { $_.Enabled -eq $false }
    $disabledUsers | Export-Csv -Path "$outputPath\Users_Disabled.csv" -NoTypeInformation
    Write-AuditLog "Found $($disabledUsers.Count) disabled user accounts" "Success"
} catch {
    Write-AuditLog "Error gathering disabled users: $_" "Error"
}

# ===== 4. INACTIVE USERS (No logon in 90 days) =====
Write-AuditLog "Gathering Inactive User Accounts (90+ days)..." "Info"
try {
    $inactiveDate = (Get-Date).AddDays(-90)
    $inactiveUsers = $users | Where-Object { 
        $_.Enabled -eq $true -and 
        ($_.LastLogonDate -eq $null -or $_.LastLogonDate -lt $inactiveDate)
    }
    $inactiveUsers | Export-Csv -Path "$outputPath\Users_Inactive_90Days.csv" -NoTypeInformation
    Write-AuditLog "Found $($inactiveUsers.Count) inactive user accounts" "Success"
} catch {
    Write-AuditLog "Error gathering inactive users: $_" "Error"
}

# ===== 5. GROUPS =====
Write-AuditLog "Gathering Group Information..." "Info"
try {
    $groups = Get-ADGroup -Filter * -Properties * | Select-Object `
        @{Name="GroupName";Expression={$_.SamAccountName}},
        @{Name="DisplayName";Expression={$_.DisplayName}},
        @{Name="GroupCategory";Expression={$_.GroupCategory}},
        @{Name="GroupScope";Expression={$_.GroupScope}},
        @{Name="Description";Expression={$_.Description}},
        @{Name="MemberCount";Expression={@(Get-ADGroupMember -Identity $_.DistinguishedName -ErrorAction SilentlyContinue).Count}},
        @{Name="WhenCreated";Expression={$_.WhenCreated}},
        @{Name="WhenChanged";Expression={$_.WhenChanged}},
        @{Name="ManagedBy";Expression={$_.ManagedBy}},
        @{Name="DistinguishedName";Expression={$_.DistinguishedName}}
    
    $groups | Export-Csv -Path "$outputPath\Groups_All.csv" -NoTypeInformation
    Write-AuditLog "Found $($groups.Count) groups" "Success"
} catch {
    Write-AuditLog "Error gathering group information: $_" "Error"
}

# ===== 6. GROUP MEMBERSHIPS =====
Write-AuditLog "Gathering Group Membership Details..." "Info"
try {
    $groupMemberships = @()
    foreach ($group in Get-ADGroup -Filter *) {
        try {
            $members = Get-ADGroupMember -Identity $group.DistinguishedName -ErrorAction SilentlyContinue
            foreach ($member in $members) {
                $groupMemberships += [PSCustomObject]@{
                    GroupName = $group.SamAccountName
                    GroupDN = $group.DistinguishedName
                    MemberName = $member.SamAccountName
                    MemberType = $member.objectClass
                    MemberDN = $member.DistinguishedName
                }
            }
        } catch {
            Write-AuditLog "Error processing group $($group.SamAccountName): $_" "Warning"
        }
    }
    $groupMemberships | Export-Csv -Path "$outputPath\Group_Memberships.csv" -NoTypeInformation
    Write-AuditLog "Exported $($groupMemberships.Count) group membership records" "Success"
} catch {
    Write-AuditLog "Error gathering group memberships: $_" "Error"
}

# ===== 7. USER GROUP MEMBERSHIPS =====
Write-AuditLog "Gathering User to Group Mappings..." "Info"
try {
    $userGroupMemberships = @()
    foreach ($user in Get-ADUser -Filter * -Properties MemberOf) {
        $groupList = $user.MemberOf | ForEach-Object {
            (Get-ADGroup -Identity $_).SamAccountName
        }
        $userGroupMemberships += [PSCustomObject]@{
            UserName = $user.SamAccountName
            DisplayName = $user.Name
            Groups = ($groupList -join "; ")
            GroupCount = $groupList.Count
        }
    }
    $userGroupMemberships | Export-Csv -Path "$outputPath\User_Group_Memberships.csv" -NoTypeInformation
    Write-AuditLog "Exported user group memberships for $($userGroupMemberships.Count) users" "Success"
} catch {
    Write-AuditLog "Error gathering user group memberships: $_" "Error"
}

# ===== 8. EMPTY GROUPS =====
Write-AuditLog "Identifying Empty Groups..." "Info"
try {
    $emptyGroups = $groups | Where-Object { $_.MemberCount -eq 0 }
    $emptyGroups | Export-Csv -Path "$outputPath\Groups_Empty.csv" -NoTypeInformation
    Write-AuditLog "Found $($emptyGroups.Count) empty groups" "Success"
} catch {
    Write-AuditLog "Error identifying empty groups: $_" "Error"
}

# ===== 9. COMPUTERS =====
Write-AuditLog "Gathering Computer Information..." "Info"
try {
    $computers = Get-ADComputer -Filter * -Properties * | Select-Object `
        @{Name="ComputerName";Expression={$_.Name}},
        @{Name="DNSHostName";Expression={$_.DNSHostName}},
        @{Name="OperatingSystem";Expression={$_.OperatingSystem}},
        @{Name="OSVersion";Expression={$_.OperatingSystemVersion}},
        @{Name="Enabled";Expression={$_.Enabled}},
        @{Name="LastLogonDate";Expression={$_.LastLogonDate}},
        @{Name="WhenCreated";Expression={$_.WhenCreated}},
        @{Name="IPv4Address";Expression={$_.IPv4Address}},
        @{Name="Description";Expression={$_.Description}},
        @{Name="DistinguishedName";Expression={$_.DistinguishedName}}
    
    $computers | Export-Csv -Path "$outputPath\Computers_All.csv" -NoTypeInformation
    Write-AuditLog "Found $($computers.Count) computer accounts" "Success"
} catch {
    Write-AuditLog "Error gathering computer information: $_" "Error"
}

# ===== 10. ORGANIZATIONAL UNITS =====
Write-AuditLog "Gathering Organizational Unit Information..." "Info"
try {
    $ous = Get-ADOrganizationalUnit -Filter * -Properties * | Select-Object `
        @{Name="Name";Expression={$_.Name}},
        @{Name="Description";Expression={$_.Description}},
        @{Name="DistinguishedName";Expression={$_.DistinguishedName}},
        @{Name="WhenCreated";Expression={$_.WhenCreated}},
        @{Name="WhenChanged";Expression={$_.WhenChanged}},
        @{Name="ManagedBy";Expression={$_.ManagedBy}}
    
    $ous | Export-Csv -Path "$outputPath\OrganizationalUnits.csv" -NoTypeInformation
    Write-AuditLog "Found $($ous.Count) organizational units" "Success"
} catch {
    Write-AuditLog "Error gathering OU information: $_" "Error"
}

# ===== 11. PRIVILEGED GROUPS =====
Write-AuditLog "Gathering Privileged Group Memberships..." "Info"
try {
    $privilegedGroups = @(
        "Domain Admins",
        "Enterprise Admins",
        "Schema Admins",
        "Administrators",
        "Account Operators",
        "Server Operators",
        "Backup Operators",
        "Print Operators"
    )
    
    $privilegedMembers = @()
    foreach ($groupName in $privilegedGroups) {
        try {
            $group = Get-ADGroup -Filter "Name -eq '$groupName'" -ErrorAction SilentlyContinue
            if ($group) {
                $members = Get-ADGroupMember -Identity $group -Recursive -ErrorAction SilentlyContinue
                foreach ($member in $members) {
                    $privilegedMembers += [PSCustomObject]@{
                        PrivilegedGroup = $groupName
                        MemberName = $member.SamAccountName
                        MemberType = $member.objectClass
                        MemberDN = $member.DistinguishedName
                    }
                }
            }
        } catch {
            Write-AuditLog "Error processing privileged group $groupName" "Warning"
        }
    }
    $privilegedMembers | Export-Csv -Path "$outputPath\Privileged_Group_Members.csv" -NoTypeInformation
    Write-AuditLog "Exported $($privilegedMembers.Count) privileged group memberships" "Success"
} catch {
    Write-AuditLog "Error gathering privileged group memberships: $_" "Error"
}

# ===== 12. SUMMARY REPORT =====
Write-AuditLog "Generating Summary Report..." "Info"
try {
    $summary = [PSCustomObject]@{
        AuditDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        DomainName = $domain.DNSRoot
        TotalUsers = $users.Count
        EnabledUsers = ($users | Where-Object { $_.Enabled -eq $true }).Count
        DisabledUsers = $disabledUsers.Count
        InactiveUsers = $inactiveUsers.Count
        TotalGroups = $groups.Count
        EmptyGroups = $emptyGroups.Count
        TotalComputers = $computers.Count
        EnabledComputers = ($computers | Where-Object { $_.Enabled -eq $true }).Count
        TotalOUs = $ous.Count
        PrivilegedAccounts = ($privilegedMembers | Select-Object -Unique MemberName).Count
    }
    
    $summary | Export-Csv -Path "$outputPath\Audit_Summary.csv" -NoTypeInformation
    Write-AuditLog "Summary report generated successfully" "Success"
} catch {
    Write-AuditLog "Error generating summary report: $_" "Error"
}

# ===== COMPLETION =====
Write-Host ""
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "Audit Complete!" -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Cyan
Write-Host "All reports have been saved to: $outputPath" -ForegroundColor Green
Write-Host ""
Write-Host "Generated Files:" -ForegroundColor Yellow
Get-ChildItem -Path $outputPath | ForEach-Object {
    Write-Host "  - $($_.Name)" -ForegroundColor White
}
Write-Host ""
