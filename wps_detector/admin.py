from django.contrib import admin
from .models import Device, WPSAttackEvent


@admin.register(Device)
class DeviceAdmin(admin.ModelAdmin):
    list_display = ('mac_address', 'vendor', 'status', 'failed_attempts',
                    'successful_connections', 'first_seen', 'last_seen')
    list_filter = ('status', 'vendor')
    search_fields = ('mac_address', 'vendor')
    ordering = ('-failed_attempts',)
    readonly_fields = ('first_seen', 'last_seen')


@admin.register(WPSAttackEvent)
class WPSAttackEventAdmin(admin.ModelAdmin):
    list_display = ('device', 'event_type', 'pin_tried', 'target_essid',
                    'success', 'timestamp')
    list_filter = ('event_type', 'success')
    search_fields = ('device__mac_address', 'target_essid', 'pin_tried')
    ordering = ('-timestamp',)
    readonly_fields = ('timestamp',)
