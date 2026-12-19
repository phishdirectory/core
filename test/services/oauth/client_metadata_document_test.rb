# frozen_string_literal: true

require "test_helper"

class Oauth::ClientMetadataDocumentTest < ActiveSupport::TestCase
  URL = "https://client.example/oauth/metadata.json"

  # A stand-in for MetadataDocumentClient that counts its fetches.
  class FakeClient
    attr_accessor :document, :error
    attr_reader :fetches

    def initialize(document)
      @document = document
      @fetches = 0
    end

    def fetch(_uri)
      @fetches += 1
      raise error if error

      document
    end
  end

  setup do
    @client = FakeClient.new(
      "client_id" => URL,
      "client_name" => "Example Client",
      "redirect_uris" => [ "https://client.example/cb", "http://localhost/callback" ],
      "token_endpoint_auth_method" => "none"
    )
  end

  def application(client_id = URL)
    Oauth::ClientMetadataDocument.new(client_id, client: @client).application
  end

  test "knows a metadata document client id" do
    assert Oauth::ClientMetadataDocument.client_id?(URL)
    assert_not Oauth::ClientMetadataDocument.client_id?("abc123")
  end

  test "keeps the client as a dynamic public application with the url as its uid" do
    app = application

    assert app.persisted?
    assert_equal URL, app.uid
    assert_equal "Example Client", app.name
    assert_not app.confidential?
    assert app.dynamic?
    assert_nil app.reload.secret
    assert_equal @client.document["redirect_uris"], app.redirect_uri.split
  end

  test "uses the kept copy for an hour, then fetches again" do
    application
    application
    assert_equal 1, @client.fetches

    travel(2.hours) do
      @client.document = @client.document.merge("client_name" => "Renamed")
      assert_equal "Renamed", application.name
    end
    assert_equal 2, @client.fetches
  end

  test "accepts a document that also lists the jwt bearer grant" do
    @client.document = @client.document.merge(
      "grant_types" => [ "authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer" ],
      "response_types" => [ "code" ]
    )

    assert application.persisted?
  end

  test "refuses a document that names another client_id" do
    @client.document = @client.document.merge("client_id" => "https://evil.example/metadata.json")

    error = assert_raises(Oauth::InvalidClientMetadataError) { application }
    assert_match(/different client_id/, error.message)
  end

  test "refuses a document with a bad redirect uri or a secret" do
    @client.document = @client.document.merge("redirect_uris" => [ "http://evil.example/cb" ])
    error = assert_raises(Oauth::InvalidClientMetadataError) { application }
    assert_match(/must use https/, error.message)

    @client.document = @client.document.merge("redirect_uris" => [ "https://client.example/cb" ],
                                              "token_endpoint_auth_method" => "client_secret_basic")
    error = assert_raises(Oauth::InvalidClientMetadataError) { application }
    assert_match(/must be none/, error.message)
  end

  [
    "https://client.example",
    "https://client.example/",
    "https://client.example/a/../b",
    "https://user@client.example/m.json",
    "https://client.example/m.json#x",
    "https://client.example/#{'a' * 2_000}",
    "https://client example/m.json"
  ].each do |client_id|
    test "refuses the client id #{client_id.truncate(40)}" do
      error = assert_raises(Oauth::InvalidClientMetadataError) { application(client_id) }
      assert_match(/not a valid metadata document URL/, error.message)
    end
  end

  test "turns a fetch error into an invalid client" do
    @client.error = Oauth::MetadataDocumentClient::FetchError.new("answered 404")

    error = assert_raises(Oauth::InvalidClientMetadataError) { application }
    assert_equal "answered 404", error.message
    assert_equal "invalid_client", error.code
  end

  test "finds the client that a parallel request saved first" do
    winner = Doorkeeper::Application.create!(name: "Winner", uid: URL, redirect_uri: "https://client.example/cb")

    # The first lookup misses the row, as it would while the other request
    # had not committed yet. The save then hits the uniqueness check.
    find_by = Doorkeeper::Application.method(:find_by)
    calls = 0
    lookup = ->(*args, **kwargs) { (calls += 1) == 1 ? nil : find_by.call(*args, **kwargs) }

    Doorkeeper::Application.stub(:find_by, lookup) do
      assert_equal winner, application
    end
  end
end
