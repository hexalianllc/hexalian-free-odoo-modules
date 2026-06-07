# -*- coding: utf-8 -*-
from . import models


def post_init_hook(env):
    """
    Set default configuration values after module installation
    """
    ICP = env['ir.config_parameter'].sudo()
    
    # Set default thresholds if not already set
    if not ICP.get_param('hex_sale_margin_analyzer.margin_healthy_threshold'):
        ICP.set_param('hex_sale_margin_analyzer.margin_healthy_threshold', '0.30')
    
    if not ICP.get_param('hex_sale_margin_analyzer.margin_warning_threshold'):
        ICP.set_param('hex_sale_margin_analyzer.margin_warning_threshold', '0.15')
    
    if not ICP.get_param('hex_sale_margin_analyzer.show_cost_to_salespeople'):
        ICP.set_param('hex_sale_margin_analyzer.show_cost_to_salespeople', 'False')


def uninstall_hook(env):
    """
    Clean up configuration parameters when module is uninstalled
    """
    params_to_remove = [
        'hex_sale_margin_analyzer.enable_margin_analyzer',
        'hex_sale_margin_analyzer.margin_healthy_threshold',
        'hex_sale_margin_analyzer.margin_warning_threshold',
        'hex_sale_margin_analyzer.show_cost_to_salespeople',
    ]
    
    env['ir.config_parameter'].sudo().search([
        ('key', 'in', params_to_remove)
    ]).unlink()
