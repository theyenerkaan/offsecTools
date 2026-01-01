"""Plugin registry for managing ATLAS plugins."""

from typing import Any

from atlas.plugins.base import BasePlugin, PluginHook


class PluginRegistry:
    """Manages plugin registration and lifecycle."""

    def __init__(self) -> None:
        """Initialize plugin registry."""
        self._plugins: list[BasePlugin] = []

    def register(self, plugin: BasePlugin) -> None:
        """
        Register a plugin.
        
        Args:
            plugin: Plugin instance to register
        """
        if plugin.enabled:
            self._plugins.append(plugin)
            print(f"[Plugin] Registered: {plugin.name} v{plugin.version}")

    def unregister(self, plugin_name: str) -> None:
        """
        Unregister a plugin by name.
        
        Args:
            plugin_name: Name of plugin to unregister
        """
        self._plugins = [p for p in self._plugins if p.name != plugin_name]

    def get_plugins(self) -> list[BasePlugin]:
        """Get all registered plugins."""
        return self._plugins

    def execute_hook(self, hook: str, *args: Any, **kwargs: Any) -> Any:
        """
        Execute a plugin hook.
        
        Args:
            hook: Hook name (from PluginHook)
            *args: Positional arguments for hook
            **kwargs: Keyword arguments for hook
            
        Returns:
            Result from hooks (may be modified by plugins)
        """
        result = args[0] if args else None

        for plugin in self._plugins:
            try:
                if hook == PluginHook.PRE_SCAN:
                    plugin.on_pre_scan(*args, **kwargs)
                elif hook == PluginHook.POST_DISCOVERY:
                    result = plugin.on_post_discovery(result)
                elif hook == PluginHook.PRE_ANALYSIS:
                    plugin.on_pre_analysis(*args, **kwargs)
                elif hook == PluginHook.POST_ANALYSIS:
                    result = plugin.on_post_analysis(result)
                elif hook == PluginHook.POST_SCAN:
                    result = plugin.on_post_scan(result)
            except Exception as e:
                print(f"[Plugin] Error in {plugin.name}: {e}")

        return result

    def run_custom_analyzers(self, endpoint: Any, http_client: Any) -> list[Any]:
        """
        Run custom analyzers from all plugins.
        
        Args:
            endpoint: Endpoint to analyze
            http_client: HTTP client instance
            
        Returns:
            Combined findings from all plugins
        """
        findings = []
        
        for plugin in self._plugins:
            try:
                plugin_findings = plugin.analyze_custom(endpoint, http_client)
                findings.extend(plugin_findings)
            except Exception as e:
                print(f"[Plugin] Error in {plugin.name} custom analyzer: {e}")
        
        return findings


# Global plugin registry instance
_global_registry = PluginRegistry()


def get_registry() -> PluginRegistry:
    """Get the global plugin registry."""
    return _global_registry
