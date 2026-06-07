# -*- coding: utf-8 -*-
from odoo import api, fields, models, _
from odoo.tools.safe_eval import safe_eval


class SaleOrder(models.Model):
    _inherit = 'sale.order'

    margin_analyzer_enabled = fields.Boolean(
        compute='_compute_margin_analyzer_enabled',
        string='Margin Analyzer Enabled'
    )
    
    total_margin_amount = fields.Monetary(
        compute='_compute_margin_totals',
        string='Total Margin',
        store=True,
        help='Total profit margin: (Price - Cost) for all lines'
    )
    
    total_margin_percent = fields.Float(
        compute='_compute_margin_totals',
        string='Margin %',
        store=True,
        help='Total margin as percentage of revenue'
    )
    
    margin_health_status = fields.Selection([
        ('excellent', 'Excellent'),
        ('good', 'Good'),
        ('warning', 'Warning'),
        ('danger', 'Danger'),
        ('loss', 'Selling at Loss!')
    ], compute='_compute_margin_health', string='Margin Health', store=False)

    @api.depends('company_id')
    def _compute_margin_analyzer_enabled(self):
        # Fix: Parse boolean string correctly using safe_eval
        # ir.config_parameter.get_param returns a string, so bool("False") is True
        param_value = self.env['ir.config_parameter'].sudo().get_param(
            'hex_sale_margin_analyzer.enable_margin_analyzer', default='True'
        )
        # Robust boolean check
        enabled = (str(param_value) == 'True')
        
        for order in self:
            order.margin_analyzer_enabled = enabled

    @api.depends('order_line.margin_amount', 'order_line.price_subtotal')
    def _compute_margin_totals(self):
        for order in self:
            total_margin = sum(order.order_line.mapped('margin_amount'))
            total_revenue = sum(order.order_line.mapped('price_subtotal'))
            
            order.total_margin_amount = total_margin
            if total_revenue:
                order.total_margin_percent = total_margin / total_revenue
            else:
                order.total_margin_percent = 0.0

    @api.depends('total_margin_percent')
    def _compute_margin_health(self):
        healthy_threshold = float(self.env['ir.config_parameter'].sudo().get_param(
            'hex_sale_margin_analyzer.margin_healthy_threshold', default=0.30
        ))
        warning_threshold = float(self.env['ir.config_parameter'].sudo().get_param(
            'hex_sale_margin_analyzer.margin_warning_threshold', default=0.15
        ))
        
        for order in self:
            margin = order.total_margin_percent
            if margin < 0:
                order.margin_health_status = 'loss'
            elif margin < warning_threshold:
                order.margin_health_status = 'danger'
            elif margin < healthy_threshold:
                order.margin_health_status = 'warning'
            elif margin < 0.50:
                order.margin_health_status = 'good'
            else:
                order.margin_health_status = 'excellent'


class SaleOrderLine(models.Model):
    _inherit = 'sale.order.line'

    line_cost = fields.Float(
        compute='_compute_line_cost',
        string='Unit Cost',
        digits='Product Price',
        help='Cost per unit from product standard price (converted to order currency)'
    )
    
    total_cost = fields.Monetary(
        compute='_compute_line_cost',
        string='Total Cost',
        store=True,
        help='Total cost: Unit Cost × Quantity'
    )
    
    margin_amount = fields.Monetary(
        compute='_compute_line_margin',
        string='Margin',
        store=True,
        help='Profit: (Price - Cost) × Quantity'
    )
    
    margin_percent = fields.Float(
        compute='_compute_line_margin',
        string='Margin %',
        store=True,
        help='Margin as percentage of line revenue'
    )
    
    margin_status = fields.Selection([
        ('excellent', 'Excellent'),
        ('good', 'Good'),
        ('warning', 'Warning'),
        ('danger', 'Danger'),
        ('loss', 'Loss')
    ], compute='_compute_line_margin', string='Status', store=False)

    @api.depends('product_id', 'product_uom_qty', 'currency_id', 'company_id', 'order_id.date_order')
    def _compute_line_cost(self):
        for line in self:
            if line.product_id:
                # Fix: Convert standard_price (Company Currency) to Order Currency
                # standard_price is always in the product's company currency
                cost_currency = line.product_id.cost_currency_id or line.company_id.currency_id
                order_currency = line.currency_id or line.order_id.currency_id
                
                # Use the order date for currency conversion rate, or today if not set
                date = line.order_id.date_order or fields.Date.today()
                
                if cost_currency and order_currency and cost_currency != order_currency:
                    line.line_cost = cost_currency._convert(
                        line.product_id.standard_price, 
                        order_currency, 
                        line.company_id, 
                        date
                    )
                else:
                    line.line_cost = line.product_id.standard_price
                    
                line.total_cost = line.line_cost * line.product_uom_qty
            else:
                line.line_cost = 0.0
                line.total_cost = 0.0

    @api.depends('price_subtotal', 'total_cost')
    def _compute_line_margin(self):
        healthy_threshold = float(self.env['ir.config_parameter'].sudo().get_param(
            'hex_sale_margin_analyzer.margin_healthy_threshold', default=0.30
        ))
        warning_threshold = float(self.env['ir.config_parameter'].sudo().get_param(
            'hex_sale_margin_analyzer.margin_warning_threshold', default=0.15
        ))
        
        for line in self:
            margin_amt = line.price_subtotal - line.total_cost
            line.margin_amount = margin_amt
            
            if line.price_subtotal:
                margin_pct = margin_amt / line.price_subtotal
                line.margin_percent = margin_pct
                
                # Determine status
                if margin_pct < 0:
                    line.margin_status = 'loss'
                elif margin_pct < warning_threshold:
                    line.margin_status = 'danger'
                elif margin_pct < healthy_threshold:
                    line.margin_status = 'warning'
                elif margin_pct < 0.50:
                    line.margin_status = 'good'
                else:
                    line.margin_status = 'excellent'
            else:
                line.margin_percent = 0.0
                line.margin_status = 'warning'
