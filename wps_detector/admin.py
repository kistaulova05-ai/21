from django.contrib import admin
from .models import Device, WPSAttackEvent


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    list_display = ('mac_address', 'ip_address', 'vendor', 'status', 'failed_attempts', 'last_seen')
    list_filter = ('status',)
    search_fields = ('mac_address', 'ip_address', 'vendor')


@admin.register(WPSAttackEvent)
class WPSAttackEventAdmin(admin.ModelAdmin):
    list_display = ('device', 'event_type', 'timestamp', 'target_bssid', 'target_essid', 'success')
    list_filter = ('event_type', 'success')
    search_fields = ('device__mac_address', 'target_bssid', 'target_essid')
