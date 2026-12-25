class ProductsController < ApplicationController
  def index
    # ruleid: ruby-sql-injection
    Product.where("name = '#{params[:name]}'")
    # ok: ruby-sql-injection
    Product.where("name = ?", params[:name])
    # ok: ruby-sql-injection
    Product.where(name: params[:name])
    # ok: ruby-sql-injection
    Product.where("id = #{params[:id].to_i}")
    # ruleid: ruby-sql-injection
    Product.connection.execute("DELETE FROM products WHERE name = '" + params[:name] + "'")
  end

  def run
    # ruleid: ruby-command-injection
    system("convert #{params[:file]}")
    # ok: ruby-command-injection
    system("convert", params[:file])
    # ok: ruby-command-injection
    system("convert #{Shellwords.escape(params[:file])}")
    # ruleid: ruby-code-injection
    params[:kind].constantize
    # ruleid: ruby-code-injection
    eval(params[:code])
    # ok: ruby-code-injection
    "Product".constantize
  end

  def files
    # ruleid: ruby-path-traversal
    File.read("/data/" + params[:file])
    # ok: ruby-path-traversal
    File.read("/data/" + File.basename(params[:file]))
    # ruleid: ruby-path-traversal
    send_file(params[:file])
    # ruleid: ruby-unsafe-deserialization
    Marshal.load(cookies[:cart])
    # ok: ruby-unsafe-deserialization
    JSON.parse(cookies[:cart])
  end

  def fetch
    # ruleid: ruby-server-side-request
    Net::HTTP.get(URI(params[:address]))
    # ok: ruby-server-side-request
    Net::HTTP.get(URI("https://api.example.com/products/#{params[:id]}"))
    # ruleid: ruby-tls-not-checked
    http.verify_mode = OpenSSL::SSL::VERIFY_NONE
    # ok: ruby-tls-not-checked
    http.verify_mode = OpenSSL::SSL::VERIFY_PEER
  end

  def page
    # ruleid: ruby-cross-site-scripting
    "<h1>#{params[:name]}</h1>".html_safe
    # ok: ruby-cross-site-scripting
    "<h1>#{h(params[:name])}</h1>".html_safe
    # ruleid: ruby-template-injection
    ERB.new(params[:page])
    # ok: ruby-template-injection
    ERB.new("<%= name %>")
    # ruleid: ruby-open-redirect
    redirect_to params[:next]
    # ok: ruby-open-redirect
    redirect_to product_path(params[:id])
  end

  def store(password, token)
    # ruleid: ruby-all-fields-allowed
    User.create(params.permit!)
    # ok: ruby-all-fields-allowed
    User.create(params.permit(:name))
    # ruleid: ruby-weak-password-hash
    Digest::MD5.hexdigest(password)
    # ok: ruby-weak-password-hash
    Digest::MD5.hexdigest(token)
  end
end

class CheckedController < ApplicationController
  def index
    order = params[:order]
    return head(:bad_request) unless %w[name price].include?(order)
    # ok: ruby-sql-injection
    Product.order("products.name " + order)
    column = params[:column]
    return head(:bad_request) unless ALLOWED_COLUMNS.include?(column)
    # ok: ruby-sql-injection
    Product.where("#{column} > 1")
  end
end
