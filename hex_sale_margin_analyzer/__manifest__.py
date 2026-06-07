{
    'name': 'Sales Margin Analyzer: Real-Time Profit Visibility & Cost Protection',
    'version': '1.0.1',
    'category': 'Sales/Sales',
    'summary': 'Live Profit Margin Tracking | Visual Health Indicators | Cost Visibility | Prevent Selling at Loss | B2B Sales Intelligence',
    'description': """
Sales Margin Analyzer - Never Sell at a Loss Again
===================================================

**The Problem:** Most B2B sales teams create quotations **blind** - they don't see profit margins until after the order is confirmed. This leads to accidental losses, poor negotiations, and frustrated management.

**The Solution:** Real-time profit margin visibility with intelligent visual indicators that help sales reps make better decisions on the spot.

**Top Features:**
------------------------
*   **📊 Real-Time Margin Calculation**: See profit margins instantly as you build quotes
*   **🎯 Visual Health Indicators**: Color-coded badges (Green/Yellow/Red) for instant margin assessment
*   **💰 Per-Line Visibility**: Track margin on every order line - identify problematic products
*   **🔒 Cost Protection**: Optional cost visibility with security groups (manager-only access)
*   **⚠️ Loss Prevention**: Bright red alerts when selling below cost
*   **⚙️ Configurable Thresholds**: Set your own healthy/warning/danger margin levels
*   **📈 Order Summary**: Total margin amount and percentage at a glance
*   **🔐 Role-Based Access**: Control who sees costs vs margins

**Perfect For:**
- B2B Sales Teams
- Manufacturing Companies
- Distribution & Wholesale Businesses
- Any company tracking product costs
- Sales Managers needing profitability oversight

**How It Works:**
1. Install and enable in Sales Settings
2. Configure margin thresholds (defaults: >30% green, 15-30% yellow, <15% red)
3. Sales reps see margin indicators as they quote
4. Managers get full cost visibility (optional)
5. Everyone prevents selling at a loss

**Business Impact:**
- ✅ Prevent accidental loss-making sales
- ✅ Improve sales negotiation leverage
- ✅ Give management real-time profitability visibility
- ✅ Identify problematic products/customers
- ✅ Make data-driven pricing decisions

**Keywords:**
margin, profit, profitability, cost, pricing, sales intelligence, B2B, loss prevention, margin analysis, profit tracking, sales analytics, cost visibility, pricing strategy, gross margin, contribution margin, sales performance.
    """,
    'author': 'Hexalian LLC',
    'website': 'https://hexalian.com',
    'license': 'LGPL-3',
    'depends': ['sale_management', 'product', 'sales_team'],
    'data': [
        'security/security.xml',
        'security/ir.model.access.csv',
        'data/default_config.xml',
        'views/res_config_settings_view.xml',
        'views/sale_order_view.xml',
        
    ],
    'images': ['static/description/image.png'],
    'installable': True,
    'application': False,
    'auto_install': False,
    'post_init_hook': 'post_init_hook',
    'uninstall_hook': 'uninstall_hook',
}
